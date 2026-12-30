using System.Globalization;
using System.Resources;

namespace DropPorter.Wpf;

public static class UiText
{
    private static readonly ResourceManager Resources = new("DropPorter.Wpf.Strings", typeof(UiText).Assembly);
    internal static CultureInfo? PreviewCulture { get; set; }
    internal static CultureInfo Culture => PreviewCulture ?? CultureInfo.CurrentUICulture;

    public static string SendTab => Get(nameof(SendTab));
    internal static string FindDevices => Get(nameof(FindDevices));
    public static string ReceiveTab => Get(nameof(ReceiveTab));
    public static string Settings => Get(nameof(Settings));
    public static string Files => Get(nameof(Files));
    public static string SendFiles => Get(nameof(SendFiles));
    internal static string CheckingSize => Get(nameof(CheckingSize));
    public static string DropFilesHint => Get(nameof(DropFilesHint));
    internal static string DropFileImportError => Get(nameof(DropFileImportError));
    public static string AddFiles => Get(nameof(AddFiles));
    public static string AddSendFiles => Get(nameof(AddSendFiles));
    public static string ChooseFiles => Get(nameof(ChooseFiles));
    public static string ChooseSendFiles => Get(nameof(ChooseSendFiles));
    public static string ChangeFiles => Get(nameof(ChangeFiles));
    public static string SendFileList => Get(nameof(SendFileList));
    public static string RemoveFile => Get(nameof(RemoveFile));
    public static string RemoveThisFile => Get(nameof(RemoveThisFile));
    public static string WifiRecoveryTitle => Get(nameof(WifiRecoveryTitle));
    public static string RestoreWifi => Get(nameof(RestoreWifi));
    public static string Later => Get(nameof(Later));
    public static string RestoreWifiLater => Get(nameof(RestoreWifiLater));
    public static string Retry => Get(nameof(Retry));
    public static string Refresh => Get(nameof(Refresh));
    public static string RefreshDestinations => Get(nameof(RefreshDestinations));
    public static string Destination => Get(nameof(Destination));
    public static string SendDetails => Get(nameof(SendDetails));
    public static string SaveLocation => Get(nameof(SaveLocation));
    public static string Folder => Get(nameof(Folder));
    public static string Change => Get(nameof(Change));
    public static string Open => Get(nameof(Open));
    public static string ChangeSaveLocation => Get(nameof(ChangeSaveLocation));
    public static string OpenSaveLocation => Get(nameof(OpenSaveLocation));
    public static string Sender => Get(nameof(Sender));
    public static string ReceiveConfirmation => Get(nameof(ReceiveConfirmation));
    public static string Preview => Get(nameof(Preview));
    public static string OfferPreview => Get(nameof(OfferPreview));
    public static string ReceiveDetails => Get(nameof(ReceiveDetails));
    public static string SavedFiles => Get(nameof(SavedFiles));
    public static string ShowInFolder => Get(nameof(ShowInFolder));
    public static string OpenFile => Get(nameof(OpenFile));
    public static string KeepWifiForTransfers => Get(nameof(KeepWifiForTransfers));
    public static string KeepWifiDescription => Get(nameof(KeepWifiDescription));
    public static string SaveSettingsError => Get(nameof(SaveSettingsError));
    public static string Close => Get(nameof(Close));
    public static string TransferredAndTotal => Get(nameof(TransferredAndTotal));
    public static string ProgressPercent => Get(nameof(ProgressPercent));
    public static string TransferProgress => Get(nameof(TransferProgress));
    public static string TransferSpeed => Get(nameof(TransferSpeed));
    public static string RemainingTime => Get(nameof(RemainingTime));
    public static string DriverRollback => Get(nameof(DriverRollback));
    public static string DriverRollbackStep1 => Get(nameof(DriverRollbackStep1));
    public static string DriverRollbackStep2 => Get(nameof(DriverRollbackStep2));
    public static string DriverRollbackDownload => Get(nameof(DriverRollbackDownload));
    public static string DriverVersionSeparator => Get(nameof(DriverVersionSeparator));
    public static string FindDeviceHelp => Get(nameof(FindDeviceHelp));
    public static string FindDeviceChecklist => Get(nameof(FindDeviceChecklist));
    public static string UnlockDevice => Get(nameof(UnlockDevice));
    public static string EnableWifiBluetooth => Get(nameof(EnableWifiBluetooth));
    public static string AirDropVisibility => Get(nameof(AirDropVisibility));
    public static string DisableHotspot => Get(nameof(DisableHotspot));
    internal static string DriverLinkError => Get(nameof(DriverLinkError));
    internal static string TransferSetupError => Get(nameof(TransferSetupError));
    internal static string StartupError => Get(nameof(StartupError));
    internal static string RestoringWifi => Get(nameof(RestoringWifi));
    internal static string ClosingTitle => Get(nameof(ClosingTitle));
    internal static string StoppingTransfer => Get(nameof(StoppingTransfer));
    internal static string WifiRecoveryNotice => Get(nameof(WifiRecoveryNotice));
    internal static string ConfirmStopAndClose => Get(nameof(ConfirmStopAndClose));
    internal static string WifiRecoveryStartError => Get(nameof(WifiRecoveryStartError));
    internal static string WifiRecoveryInProgress => Get(nameof(WifiRecoveryInProgress));
    internal static string WifiRecoveryCancelled => Get(nameof(WifiRecoveryCancelled));
    internal static string SendWifiWarning => Get(nameof(SendWifiWarning));

    internal static string ReceiveNotificationTitle => Get(nameof(ReceiveNotificationTitle));
    internal static string ReceiveNotificationAccept => Get(nameof(ReceiveNotificationAccept));
    internal static string ReceiveNotificationReject => Get(nameof(ReceiveNotificationReject));
    internal static string UnknownTotalSize => Get(nameof(UnknownTotalSize));

    internal static string FileCount(int count) =>
        string.Format(Get(count == 1 ? "FileCountOne" : "FileCountMany"), count);

    internal static string TotalSize(string size) => string.Format(Get(nameof(TotalSize)), size);
    internal static string SendTo(string device) => string.Format(Get(nameof(SendTo)), device);

    internal static string TimeRemainingLabel(string time) => string.Format(Get(nameof(TimeRemainingLabel)), time);

    internal static string Speed(string size) => string.Format(Get("BytesPerSecond"), size);

    internal static string ApproximateDuration(long seconds)
    {
        var duration = seconds < 60
            ? string.Format(Get("DurationSeconds"), seconds)
            : string.Format(Get("DurationMinutesAndSeconds"), seconds / 60, seconds % 60);
        return string.Format(Get("ApproximateTime"), duration);
    }

    internal static string ReceiveNotificationSummary(int count, string size) =>
        string.Format(Get(nameof(ReceiveNotificationSummary)), FileCount(count), size.Length == 0 ? UnknownTotalSize : size);

    private static string Get(string key) =>
        Resources.GetString(key, Culture) ?? throw new MissingManifestResourceException($"Missing UI text: {key}");
}
