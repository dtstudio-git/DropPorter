using System.IO;
using System.Runtime.InteropServices;

namespace DropPorter.Wpf;

internal static class Native
{
    private const string Library = "DropPorterBridge.dll";
    private static readonly Lazy<nint> Bridge = new(() =>
    {
        // The bridge is staged next to the host, outside the single-file extraction directory.
        var hostDirectory = Path.GetDirectoryName(Environment.ProcessPath) ?? AppContext.BaseDirectory;
        return NativeLibrary.Load(Path.Combine(hostDirectory, "runtime", Library));
    });

    internal static void LoadBridge() => _ = Bridge.Value;

    static Native()
    {
        NativeLibrary.SetDllImportResolver(typeof(Native).Assembly, (name, _, _) =>
            name == Library ? Bridge.Value : nint.Zero);
    }

    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] internal static extern void DD_RemoveUnusedRequests();
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] private static extern nint DD_FindPendingWifiRecovery();
    internal static string FindPendingWifiRecovery() => Marshal.PtrToStringUni(DD_FindPendingWifiRecovery()) ?? "";
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] private static extern nint DD_CreateLocalized(nint owner, int useEnglish);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] internal static extern int DD_Destroy(nint session);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Unicode)] internal static extern int DD_Command(nint session, TransferMode mode, BridgeCommand command, string? path, int index);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] internal static extern int DD_Value(nint session, TransferMode mode, ValueKind kind, int field = 0);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] private static extern nint DD_Text(nint session, TransferMode mode, TextField field, int index);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] internal static extern int DD_Progress(nint session, TransferMode mode, out ulong processed, out ulong total);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)] private static extern int DD_FileSize(nint session, TransferMode mode, out ulong bytes);
    internal sealed class PreparedSendFiles : Microsoft.Win32.SafeHandles.SafeHandleZeroOrMinusOneIsInvalid
    {
        public PreparedSendFiles() : base(true) { }
        protected override bool ReleaseHandle() { DD_FreeSendFiles(handle); return true; }
    }
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Unicode)]
    internal static extern PreparedSendFiles DD_PrepareSendFiles(string paths, int useEnglish);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    private static extern void DD_FreeSendFiles(nint selection);
    [DllImport(Library, CallingConvention = CallingConvention.Cdecl)]
    internal static extern void DD_ApplySendFiles(nint session, PreparedSendFiles selection);
    internal static nint CreateSession(nint owner) =>
        DD_CreateLocalized(owner, UiText.Culture.TwoLetterISOLanguageName == "ja" ? 0 : 1);
    internal static string Text(nint session, TransferMode mode, TextField field, int index = -1) => Marshal.PtrToStringUni(DD_Text(session, mode, field, index)) ?? "";

    internal static TransferState ReadTransferState(nint session, TransferMode mode)
    {
        string ReadText(TextField field, int index = -1) => Text(session, mode, field, index);
        int ReadValue(ValueKind kind, int field = 0) => DD_Value(session, mode, kind, field);
        bool Enabled(TextField field) => ReadValue(ValueKind.ControlEnabled, (int)field) == 1;

        var send = mode == TransferMode.Send;
        var incoming = ReadValue(ValueKind.HasIncoming) == 1;
        var indices = Enumerable.Range(0, ReadValue(ValueKind.ItemCount));
        var activity = (TransferActivity)ReadValue(ValueKind.Activity);
        var measurable = DD_Progress(session, mode, out var processed, out var total) == 1;
        var fileSize = DD_FileSize(session, mode, out var bytes) == 1
            ? UiText.TotalSize(TransferModel.FormatBytes(bytes))
            : incoming ? UiText.UnknownTotalSize : "";
        return new TransferState
        {
            FilePath = ReadText(TextField.FilePath),
            Status = ReadText(TextField.Status),
            Details = ReadText(TextField.Details),
            Peer = ReadText(TextField.Target),
            Action = ReadText(TextField.PrimaryAction),
            Cancel = ReadText(TextField.Cancel),
            CanChoose = Enabled(TextField.ChooseFile),
            CanAct = Enabled(TextField.PrimaryAction),
            CanCancel = Enabled(TextField.Cancel),
            CanSelect = Enabled(TextField.Target),
            CanOpenFile = Enabled(TextField.OpenFile),
            CanOpenFolder = Enabled(TextField.OpenFolder),
            CanRefreshTargets = send && ReadValue(ValueKind.CanRefreshTargets) == 1,
            Targets = send ? indices.Select(i => (ReadText(TextField.ItemLabel, i), ReadText(TextField.ItemPeerAddress, i))).ToArray() : [],
            SavedFiles = send ? [] : indices.Select(i => ReadText(TextField.ItemLabel, i)).ToArray(),
            SendFiles = send ? Enumerable.Range(0, Math.Max(0, ReadValue(ValueKind.SendFileCount)))
                .Select(i => ReadText(TextField.SendFilePath, i)).ToArray() : [],
            SendSelectionSize = send ? fileSize : "",
            Selected = ReadValue(ValueKind.SelectedItem),
            IsIncoming = incoming,
            OfferFileCount = incoming ? ReadValue(ValueKind.OfferFileCount) : 0,
            OfferSize = incoming ? fileSize : "",
            OfferPreviewPath = incoming ? ReadText(TextField.OfferPreviewPath) : "",
            ResultTitle = ReadText(TextField.ResultTitle),
            ResultDetail = ReadText(TextField.ResultDetail),
            RestorationText = ReadText(TextField.RestorationText),
            ShowDriverHelp = ReadValue(ValueKind.ShowDriverHelp) == 1,
            ShowSearchHelp = ReadValue(ValueKind.ShowSearchHelp) == 1,
            Activity = activity,
            Progress = measurable ? (processed, total) : null
        };
    }
}
