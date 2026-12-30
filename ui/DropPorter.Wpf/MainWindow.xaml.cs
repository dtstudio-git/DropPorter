using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Navigation;
using System.Windows.Shell;
using System.Windows.Threading;
using Microsoft.Win32;

namespace DropPorter.Wpf;

public partial class MainWindow : Window
{
    public TransferModel Send { get; } = new();
    private TransferModel? receive;
    public TransferModel Receive => receive ??= new();
    private nint session;
    private string[]? pendingSendFiles;
    private bool pickingSendFiles, importingDroppedFiles;
    private readonly VirtualFileDrop virtualFiles = new();
    private bool refreshing, invoking, allowClose, closeConfirmed, closingPending, wasIncoming;
    private readonly WifiRecovery wifiRecovery = new();
    private bool devicesChanged, closed;
    private readonly ReceiveOfferDecision receiveOfferDecision = new();
    private int resultRevision;
    private SavedWindowPlacement? placementOnClose;
    private SettingsWindow? settingsWindow;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(250) };
    private ReceiveNotifications? receiveNotifications;
    private readonly Task<SavedWindowPlacement?> initialPlacement;
    public MainWindow() : this(Task.Run(WindowPlacement.ReadSaved)) { }
    internal MainWindow(Task<SavedWindowPlacement?> placement)
    {
        initialPlacement = placement;
        InitializeComponent(); DataContext = this;
        AddHandler(Hyperlink.RequestNavigateEvent, new RequestNavigateEventHandler(OpenDriverSupport));
        timer.Tick += Poll;
    }
    private void OpenDriverSupport(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        try
        {
            using var browser = Process.Start(new ProcessStartInfo(e.Uri.AbsoluteUri) { UseShellExecute = true });
        }
        catch (Win32Exception)
        {
            MessageBox.Show(this, UiText.DriverLinkError,
                "Drop Porter", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }
    private void RestorePlacement(object? sender, EventArgs e)
    {
        TransferTabs.IsChromeEnabled = false;
        WindowPlacement.Restore(this, initialPlacement.GetAwaiter().GetResult());
        ContentRendered += InitializeNative;
    }
    private async void InitializeNative(object? sender, EventArgs e)
    {
        ContentRendered -= InitializeNative;
        if (closed) return;
        try
        {
            // Loading the DLL can block on disk. Only session calls need the UI thread.
            await Task.Run(Native.LoadBridge);
            if (closed) return;
            session = Native.CreateSession(new WindowInteropHelper(this).Handle);
            if (session == 0) throw new InvalidOperationException(UiText.TransferSetupError);
            ((HwndSource)PresentationSource.FromVisual(this)!).AddHook(OnDeviceChange);
            wifiRecovery.EnsureInitialScan();
            Send.Apply(new TransferState
            {
                Action = Native.Text(session, TransferMode.Send, TextField.PrimaryAction),
                CanChoose = Native.DD_Value(session, TransferMode.Send, ValueKind.ControlEnabled, (int)TextField.ChooseFile) == 1
            });
            if (receive is not null) RefreshReceive();
            TransferTabs.IsChromeEnabled = true;
            timer.Start();
        }
        catch (Exception error) when (error is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException or InvalidOperationException)
        {
            if (closed) return;
            MessageBox.Show(this, UiText.StartupError,
                "Drop Porter", MessageBoxButton.OK, MessageBoxImage.Error); Close();
            return;
        }
    }
    private void ReceiveSelected(object sender, RoutedEventArgs e)
    {
        if (sender is not TabItem tab || e.OriginalSource != tab || tab.Content is not null) return;
        if (session != 0) RefreshReceive();
        tab.Content = ((DataTemplate)tab.Resources["ReceivePage"]).LoadContent();
    }
    private void RefreshReceive()
    {
        refreshing = true;
        try { Receive.Apply(Native.ReadTransferState(session, TransferMode.Receive)); }
        finally { refreshing = false; }
        if (receiveNotifications is null)
        {
            receiveNotifications = new(Dispatcher, OnReceiveNotification);
            _ = Task.Run(receiveNotifications.Register);
        }
    }
    private void Poll(object? sender, EventArgs e)
    {
        if (session == 0 || invoking || wifiRecovery.IsRunning) return;
        if (closingPending || Native.DD_Value(session, TransferMode.Send, ValueKind.PollRequired) != 0)
            Invoke(TransferMode.Send, BridgeCommand.Poll);
        else if (devicesChanged || wifiRecovery.InitialScanReady)
            RefreshRecovery();
    }
    private nint OnDeviceChange(nint hwnd, int message, nint wParam, nint lParam, ref bool handled)
    {
        const int wmDeviceChange = 0x0219, dbtDevNodesChanged = 0x0007;
        if (message == wmDeviceChange && wParam == dbtDevNodesChanged) devicesChanged = true;
        return 0;
    }
    private void Refresh()
    {
        if (session == 0) return;
        refreshing = true;
        try
        {
            var sendState = Native.ReadTransferState(session, TransferMode.Send);
            if (!sendState.CanChoose || closingPending || wifiRecovery.IsRestoring) pendingSendFiles = null;
            Send.Apply(pendingSendFiles is null ? sendState : sendState.WithPendingSendFiles(pendingSendFiles));
            receive?.Apply(Native.ReadTransferState(session, TransferMode.Receive));
        }
        finally { refreshing = false; }
        var incoming = receive?.IsIncoming == true;
        if (incoming && !wasIncoming)
        {
            TransferTabs.SelectedIndex = (int)TransferMode.Receive;
            if (!IsActive) FlashTaskbar();
        }
        wasIncoming = incoming;
        var offer = incoming && !closeConfirmed ? Native.Text(session, TransferMode.Receive, TextField.OfferToken) : "";
        DateTimeOffset? expiration = offer.Length != 0 && DateTimeOffset.TryParseExact(Native.Text(session, TransferMode.Receive, TextField.OfferExpiration),
            "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var deadline)
            ? deadline : null;
        if (receive is not null) receiveNotifications?.Update(offer, expiration, receive.Peer, receive.OfferNotificationText);
        RefreshRecovery();
        if (!wifiRecovery.IsTransferActive && pendingSendFiles is null && !importingDroppedFiles)
            virtualFiles.RemoveUnused(Send.SendFiles);
        if (Native.DD_Value(session, TransferMode.Send, ValueKind.ConfirmClose) != 1) closeConfirmed = false;
        if (!invoking)
        {
            int revision = Native.DD_Value(session, TransferMode.Send, ValueKind.ResultRevision);
            if (revision != resultRevision)
            {
                resultRevision = revision;
                TransferTabs.SelectedIndex = Native.DD_Value(session, TransferMode.Send, ValueKind.ResultTab);
                Activate();
            }
        }
        if (!invoking && Native.DD_Value(session, TransferMode.Send, ValueKind.CloseReady) == 1)
        {
            allowClose = true;
            Close();
            return;
        }
        if (!invoking && !wifiRecovery.IsRunning &&
            receiveOfferDecision.TakePending(offer, expiration, DateTimeOffset.UtcNow, closeConfirmed) is { } decision)
            RespondToOffer(offer, decision);
    }
    private void Invoke(TransferMode mode, BridgeCommand command, string? path = null, int index = -1)
    {
        if (session == 0 || invoking || wifiRecovery.IsRunning) return;
        invoking = true;
        try { Native.DD_Command(session, mode, command, path, index); }
        finally { invoking = false; Refresh(); }
    }
    private void RefreshRecovery()
    {
        wifiRecovery.RefreshTransferState(session);
        if (devicesChanged && !wifiRecovery.IsTransferActive && !wifiRecovery.IsRestoring)
        {
            devicesChanged = false;
            wifiRecovery.RefreshRequest(session);
        }
        UpdateRecoveryNotice();
    }
    private void UpdateRecoveryNotice()
    {
        wifiRecovery.RefreshRestoringState(session);
        var restoringKept = wifiRecovery.IsRestoringKeptRadio;
        var manualRestoring = wifiRecovery.IsRunning;
        var closeReady = session != 0 && Native.DD_Value(session, TransferMode.Send, ValueKind.CloseReady) == 1;
        if (closingPending && !restoringKept && !wifiRecovery.IsTransferActive && !closeReady) closingPending = false;
        var closing = closingPending;
        var showOverlay = closing || restoringKept;
        var hasRequest = wifiRecovery.HasVisibleRequest;
        BusyOverlay.Visibility = showOverlay ? Visibility.Visible : Visibility.Collapsed;
        if (showOverlay)
        {
            BusyOverlayTitle.Text = closing ? UiText.ClosingTitle : UiText.RestoringWifi;
            var detail = !closing ? "" : restoringKept ? UiText.RestoringWifi : wifiRecovery.IsTransferActive ? UiText.StoppingTransfer : "";
            BusyOverlayDetail.Text = detail;
            BusyOverlayDetail.Visibility = detail.Length != 0 ? Visibility.Visible : Visibility.Collapsed;
        }
        RecoveryNotice.Visibility = !showOverlay && (hasRequest || manualRestoring) ? Visibility.Visible : Visibility.Collapsed;
        RecoveryButton.Visibility = hasRequest ? Visibility.Visible : Visibility.Collapsed;
        RecoveryButton.IsEnabled = hasRequest && !manualRestoring && !wifiRecovery.IsTransferActive;
        DismissRecoveryButton.Visibility = RecoveryButton.Visibility;
        DismissRecoveryButton.IsEnabled = RecoveryButton.IsEnabled;
        RecoveryDriverHelp.Visibility = wifiRecovery.ShowDriverHelp ? Visibility.Visible : Visibility.Collapsed;
        RecoveryButton.Content = wifiRecovery.ShowDriverHelp ? UiText.Retry : UiText.RestoreWifi;
        RecoveryTitle.Text = UiText.WifiRecoveryTitle;
        RecoveryStatus.Text = wifiRecovery.Message.Length != 0 ? wifiRecovery.Message : UiText.WifiRecoveryNotice;
        RecoveryStatusLine.IsBusy = manualRestoring;
        var blocking = showOverlay || manualRestoring;
        UpdateTaskbar(blocking);
        TransferTabs.IsChromeEnabled = !blocking;
    }

    private void DismissRecovery(object sender, RoutedEventArgs e)
    {
        if (wifiRecovery.Dismiss(session, invoking)) UpdateRecoveryNotice();
    }

    private async void RestoreWifi(object sender, RoutedEventArgs e) =>
        await wifiRecovery.RestoreAsync(session, invoking, UpdateRecoveryNotice, Refresh);
    private async void ChooseSendFile(object sender, RoutedEventArgs e) => await PickSendFiles(append: false);
    private async void AddSendFiles(object sender, RoutedEventArgs e) => await PickSendFiles(append: true);

    private async Task PickSendFiles(bool append)
    {
        if (pickingSendFiles || !Send.CanChoose) return;
        pickingSendFiles = true;
        try
        {
            await SendFilePicker.ShowAsync(new WindowInteropHelper(this).Handle, paths =>
                Dispatcher.InvokeAsync(() => SetSendFiles(append ? Send.WithAdditionalFiles(paths) : paths)).Task.Unwrap());
        }
        finally { pickingSendFiles = false; }
    }
    private async Task SetSendFiles(IEnumerable<string> paths)
    {
        if (session == 0 || invoking || closingPending || wifiRecovery.IsRestoring || !Send.CanChoose) return;
        var files = paths.ToArray();
        pendingSendFiles = files;
        // Update the list before querying the filesystem, including on a slow network share.
        // Suppress two-way selection callbacks just as during a regular state refresh.
        refreshing = true;
        try { Send.Apply(Native.ReadTransferState(session, TransferMode.Send).WithPendingSendFiles(files)); }
        finally { refreshing = false; }
        var useEnglish = UiText.Culture.TwoLetterISOLanguageName == "ja" ? 0 : 1;
        using var selection = await Task.Run(() => Native.DD_PrepareSendFiles(string.Join("\n", files), useEnglish));
        // A new drop, a different operation or a closed window can supersede this selection.
        if (!ReferenceEquals(pendingSendFiles, files)) return;
        pendingSendFiles = null;
        if (session == 0) return;
        if (!closingPending && !wifiRecovery.IsRestoring)
            Native.DD_ApplySendFiles(session, selection);
        Refresh();
    }
    private async void RemoveSendFile(object sender, RoutedEventArgs e)
    {
        if (!Send.CanChoose || sender is not FrameworkElement { DataContext: string path }) return;
        var files = Send.SendFiles.ToList();
        if (files.Remove(path)) await SetSendFiles(files);
    }
    private void ChooseReceiveFolder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Multiselect = false, InitialDirectory = Receive.FilePath };
        if (dialog.ShowDialog(this) == true) Invoke(TransferMode.Receive, BridgeCommand.SelectPath, dialog.FolderName);
    }
    private void TargetChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!refreshing) Invoke(TransferMode.Send, BridgeCommand.SelectItem, index: ((ListBox)sender).SelectedIndex);
    }
    private void TargetDoubleClick(object sender, MouseButtonEventArgs e)
    {
        var list = (ListBox)sender;
        if (ItemsControl.ContainerFromElement(list, (DependencyObject)e.OriginalSource) is ListBoxItem && Send.CanAct) SendAction(sender, e);
    }
    private void UpdateTaskbar(bool restoring)
    {
        var measured = Send.HasProgress ? Send : receive?.HasProgress == true ? receive : null;
        Taskbar.ProgressState = restoring || Send.ShowBusyRing || receive?.ShowBusyRing == true
            ? TaskbarItemProgressState.Indeterminate
            : measured is null ? TaskbarItemProgressState.None : TaskbarItemProgressState.Normal;
        Taskbar.ProgressValue = measured?.ProgressValue / 100 ?? 0;
    }
    private void FlashTaskbar()
    {
        // Flash until the user brings the window forward; do not steal focus.
        var info = new FlashInfo { Size = (uint)Marshal.SizeOf<FlashInfo>(), Window = new WindowInteropHelper(this).Handle, Flags = FlashAll | FlashUntilForeground };
        FlashWindowEx(ref info);
    }
    private const uint FlashAll = 3, FlashUntilForeground = 12;
    [StructLayout(LayoutKind.Sequential)]
    private struct FlashInfo { public uint Size; public nint Window; public uint Flags; public uint Count; public uint Timeout; }
    [DllImport("user32.dll")] private static extern bool FlashWindowEx(ref FlashInfo info);
    private void SavedFileChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!refreshing) Invoke(TransferMode.Receive, BridgeCommand.SelectItem, index: ((ListBox)sender).SelectedIndex);
    }
    private void SendAction(object sender, RoutedEventArgs e)
    {
        if (pendingSendFiles is null && !importingDroppedFiles) Invoke(TransferMode.Send, BridgeCommand.Start);
    }
    private void RefreshTargets(object sender, RoutedEventArgs e) => Invoke(TransferMode.Send, BridgeCommand.RefreshTargets);
    private void SendCancel(object sender, RoutedEventArgs e) => Invoke(TransferMode.Send, BridgeCommand.Cancel);
    private void ReceiveAction(object sender, RoutedEventArgs e) => Invoke(TransferMode.Receive, BridgeCommand.Start);
    private void ReceiveCancel(object sender, RoutedEventArgs e) => Invoke(TransferMode.Receive, BridgeCommand.Cancel);
    private void OnReceiveNotification(string offer, string action)
    {
        if (session == 0 || closeConfirmed || offer != Native.Text(session, TransferMode.Receive, TextField.OfferToken)) return;
        switch (action)
        {
            case "open":
                settingsWindow?.Close();
                TransferTabs.SelectedIndex = (int)TransferMode.Receive;
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
                break;
            case "accept":
            case "reject":
                var decision = action == "accept" ? OfferDecision.Accept : OfferDecision.Reject;
                if (receiveOfferDecision.Submit(offer, decision, invoking || refreshing || wifiRecovery.IsRunning) is { } response)
                    RespondToOffer(offer, response);
                break;
        }
    }
    private void RespondToOffer(string offer, OfferDecision decision) =>
        Invoke(TransferMode.Receive, BridgeCommand.RespondToOffer, offer, (int)decision);
    private void OpenFile(object sender, RoutedEventArgs e) => Invoke(TransferMode.Receive, BridgeCommand.OpenFile);
    private void ShowInFolder(object sender, RoutedEventArgs e) => Invoke(TransferMode.Receive, BridgeCommand.ShowInFolder);
    private void SavedFileDoubleClick(object sender, MouseButtonEventArgs e)
    {
        var list = (ListBox)sender;
        if (ItemsControl.ContainerFromElement(list, (DependencyObject)e.OriginalSource) is ListBoxItem && Receive.CanOpenFile) OpenFile(sender, e);
    }
    private bool CanAcceptFileDrop(DragEventArgs e) =>
        session != 0 && !invoking && !importingDroppedFiles && !closingPending && !wifiRecovery.IsRestoring &&
        Send.CanChoose && (e.AllowedEffects & DragDropEffects.Copy) != 0;

    private void FileDragOver(object sender, DragEventArgs e)
    {
        e.Effects = CanAcceptFileDrop(e) &&
            (e.Data.GetDataPresent(DataFormats.FileDrop) || VirtualFileDrop.IsSupported(e.Data))
            ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void FileDrop(object sender, DragEventArgs e)
    {
        e.Handled = true;
        e.Effects = DragDropEffects.None;
        if (!CanAcceptFileDrop(e)) return;
        var paths = e.Data.GetDataPresent(DataFormats.FileDrop) ? e.Data.GetData(DataFormats.FileDrop) as string[] : null;
        if (paths is not { Length: > 0 })
        {
            if (!VirtualFileDrop.IsSupported(e.Data)) return;
            importingDroppedFiles = true;
            try { paths = virtualFiles.Stage(e.Data, Send.SendFiles.Count); }
            catch (Exception error) when (error is COMException or IOException or InvalidDataException or UnauthorizedAccessException)
            {
                Debug.WriteLine(error);
                MessageBox.Show(this, UiText.DropFileImportError, Title, MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            finally { importingDroppedFiles = false; }
        }
        if (!CanAcceptFileDrop(e)) return;
        e.Effects = DragDropEffects.Copy;
        TransferTabs.SelectedIndex = (int)TransferMode.Send;
        await SetSendFiles(Send.WithAdditionalFiles(paths));
    }
    private void OpenFolder(object sender, RoutedEventArgs e) => Invoke(TransferMode.Receive, BridgeCommand.OpenFolder);
    private void OpenSettings(object sender, RoutedEventArgs e)
    {
        if (session == 0 || settingsWindow is not null) return;
        settingsWindow = new SettingsWindow(session) { Owner = this };
        try { settingsWindow.ShowDialog(); }
        finally { settingsWindow = null; }
        Refresh();
    }
    private void WindowClosing(object? sender, CancelEventArgs e)
    {
        if (wifiRecovery.IsRunning || importingDroppedFiles) { e.Cancel = true; return; }
        placementOnClose = WindowPlacement.Capture(this);
        if (session == 0 || allowClose) return;
        if (!closeConfirmed && Native.DD_Value(session, TransferMode.Send, ValueKind.ConfirmClose) == 1)
        {
            var answer = MessageBox.Show(this, UiText.ConfirmStopAndClose,
                "Drop Porter", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (answer != MessageBoxResult.Yes) { e.Cancel = true; return; }
            closeConfirmed = true;
        }
        e.Cancel = Native.DD_Command(session, TransferMode.Send, BridgeCommand.RequestClose, null, -1) != 1;
        if (e.Cancel) closingPending = true;
        Refresh();
    }
    private void WindowClosed(object? sender, EventArgs e)
    {
        closed = true;
        ContentRendered -= InitializeNative;
        pendingSendFiles = null;
        WindowPlacement.Save(placementOnClose);
        timer.Stop();
        receiveNotifications?.Dispose();
        if (session != 0 && Native.DD_Destroy(session) == 1) session = 0;
        if (session == 0) virtualFiles.RemoveUnused([]);
    }
}
