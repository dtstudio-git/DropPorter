using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Windows.Media.Imaging;

namespace DropPorter.Wpf;

public sealed record SendTargetRow(string Name, string Suffix, string FullAddress)
{
    public string AccessibleName => Suffix.Length == 0 ? Name : $"{Name} {Suffix}";

    internal static SendTargetRow Create(string label, string address)
    {
        if (address.Length != 12) return new(label, "", "");
        var fullAddress = string.Join(":", Enumerable.Range(0, 6).Select(index => address.Substring(index * 2, 2)));
        var suffix = $"[{fullAddress[^8..]}]";
        var name = label.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)
            ? label[..^suffix.Length].TrimEnd() : label;
        return new(name, suffix, fullAddress);
    }
}

public sealed class TransferModel : INotifyPropertyChanged
{
    private int selected = -1;
    public ObservableCollection<string> Items { get; } = [];
    public ObservableCollection<SendTargetRow> Targets { get; } = [];
    public string FilePath { get; private set; } = "";
    public string Status { get; private set; } = "";
    public string Details { get; private set; } = "";
    public string Peer { get; private set; } = "";
    public bool HasPeer => !string.IsNullOrEmpty(Peer);
    public string Action { get; private set; } = "";
    public string Cancel { get; private set; } = "";
    public bool CanChoose { get; private set; }
    public bool CanAct { get; private set; }
    public bool CanCancel { get; private set; }
    public bool CanSelect { get; private set; }
    public bool CanRefreshTargets { get; private set; }
    public bool CanOpenFile { get; private set; }
    public bool CanOpenFolder { get; private set; }
    public int Selected { get => selected; set { if (selected != value) { selected = value; Changed(nameof(Selected)); } } }
    public bool IsIncoming { get; private set; }
    public bool ShowRegular => !IsIncoming;
    public int OfferFileCount { get; private set; }
    public string OfferFileCountText => UiText.FileCount(OfferFileCount);
    public string OfferSize { get; private set; } = "";
    public string OfferNotificationText => UiText.ReceiveNotificationSummary(OfferFileCount, OfferSize);
    public BitmapSource? OfferPreview { get; private set; }
    public bool HasOfferPreview => offerPreviewPath.Length != 0;
    public string ResultTitle { get; private set; } = "";
    public string ResultDetail { get; private set; } = "";
    public string RestorationText { get; private set; } = "";
    public bool ShowResult => !IsIncoming && !string.IsNullOrEmpty(ResultTitle);
    public bool ShowResultDetail => !string.IsNullOrEmpty(ResultDetail);
    public bool ShowRestoration => !string.IsNullOrEmpty(RestorationText);
    public bool ShowDriverHelp { get; private set; }
    public bool ShowStatus => (!ShowResult || IsStagePending) && !string.IsNullOrEmpty(Status);
    public bool ShowReceiveStatus => !string.IsNullOrEmpty(Status) && (ShowStatus || CanCancel);
    public string SendFooterText
    {
        get
        {
            if (ShowStatus) return Status;
            if (ShowResult || !CanChoose) return "";
            return UiText.SendWifiWarning;
        }
    }
    public bool ShowCancel => CanCancel || HasProgress || IsStagePending || IsIncoming;
    public bool HasSavedActions => HasSavedFiles && !IsIncoming;
    public bool EmphasizeReceive => !HasSavedActions;
    public bool DefaultReceiveAction => ShowRegular && EmphasizeReceive;
    public bool HasProgress { get; private set; }
    public bool IsStagePending { get; private set; }
    public bool ShowBusyRing { get; private set; }
    public bool ShowDetails => !ShowResult && !HasProgress && !IsStagePending && !IsIncoming && !string.IsNullOrEmpty(Details);
    private readonly ObservableCollection<string> sendFiles = [];
    public IReadOnlyList<string> SendFiles => sendFiles;
    private void UpdateSendFiles(IReadOnlyList<string> paths)
    {
        int first = 0, oldEnd = sendFiles.Count, newEnd = paths.Count;
        while (first < oldEnd && first < newEnd && sendFiles[first] == paths[first]) first++;
        while (oldEnd > first && newEnd > first && sendFiles[oldEnd - 1] == paths[newEnd - 1])
        {
            oldEnd--;
            newEnd--;
        }
        for (int i = oldEnd - 1; i >= first; i--) sendFiles.RemoveAt(i);
        for (int i = first; i < newEnd; i++) sendFiles.Insert(i, paths[i]);
    }
    internal IReadOnlyList<string> WithAdditionalFiles(IEnumerable<string> paths)
    {
        var files = SendFiles.ToList();
        var seen = new HashSet<string>(files, StringComparer.Ordinal);
        foreach (var path in paths)
            if (seen.Add(path)) files.Add(path);
        return files;
    }
    public string SendSelectionSize { get; private set; } = "";
    public int SendFileCount => SendFiles.Count;
    public string SendFileCountText => UiText.FileCount(SendFileCount);
    public bool HasFile => SendFiles.Count != 0;
    public bool HasNoFile => !HasFile;
    public string FilePickLabel => HasFile ? UiText.ChangeFiles : UiText.ChooseFiles;
    public string FilePickAccessibleName => HasFile ? UiText.ChangeFiles : UiText.ChooseSendFiles;
    public bool ShowSearchHelp { get; private set; }
    public bool ShowItems => Targets.Count > 0 && CanSelect;
    public SendTargetRow? SelectedTarget => Selected >= 0 && Selected < Targets.Count ? Targets[Selected] : null;
    public string SendActionLabel
    {
        get
        {
            if (!CanSelect || SelectedTarget is not { } target) return Action.Length == 0 ? UiText.FindDevices : Action;
            bool duplicateName = Targets.Any(other => other != target &&
                string.Equals(other.Name, target.Name, StringComparison.OrdinalIgnoreCase));
            return UiText.SendTo(duplicateName ? target.AccessibleName : target.Name);
        }
    }
    public bool ShowTargetSummary => !ShowItems && (!CanChoose || ShowResult) && SelectedTarget is not null;
    public bool ShowTargetSection => CanRefreshTargets || ShowItems || ShowTargetSummary;
    public bool HasSavedFiles => Items.Count > 0;
    public double ProgressValue { get; private set; }
    public string ProgressPercent { get; private set; } = "";
    public string TransferredText { get; private set; } = "";
    public string SpeedText { get; private set; } = "";
    public string RemainingText { get; private set; } = "";
    public string RemainingLabel => RemainingText.Length != 0 ? UiText.TimeRemainingLabel(RemainingText) : "";
    public bool HasSpeed => SpeedText.Length != 0;
    public bool HasRemaining => RemainingText.Length != 0;
    public bool HasProgressMetrics => HasSpeed || HasRemaining;
    public event PropertyChangedEventHandler? PropertyChanged;
    private void Changed(string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private const double SpeedWindowSeconds = 3;
    private string offerPreviewPath = "";
    private bool loadingOfferPreview;
    private readonly Queue<(TimeSpan At, ulong Bytes)> samples = new();
    private readonly TransferEta transferEta = new();
    internal void Apply(TransferState state)
    {
        FilePath = state.FilePath;
        Status = state.Status;
        Details = state.Details;
        Peer = state.Peer;
        Action = state.Action;
        Cancel = state.Cancel;
        CanChoose = state.CanChoose;
        CanAct = state.CanAct;
        CanCancel = state.CanCancel;
        CanSelect = state.CanSelect;
        CanOpenFile = state.CanOpenFile;
        CanOpenFolder = state.CanOpenFolder;

        var targets = state.Targets.Select(target => SendTargetRow.Create(target.Label, target.Address)).ToArray();
        if (!Targets.SequenceEqual(targets))
        {
            Targets.Clear();
            foreach (var target in targets) Targets.Add(target);
        }
        if (!Items.SequenceEqual(state.SavedFiles))
        {
            Items.Clear();
            foreach (var file in state.SavedFiles) Items.Add(file);
        }

        Selected = state.Selected;
        IsIncoming = state.IsIncoming;
        ResultTitle = state.ResultTitle;
        ResultDetail = state.ResultDetail;
        RestorationText = state.RestorationText;
        ShowDriverHelp = state.ShowDriverHelp;
        ShowSearchHelp = state.ShowSearchHelp;
        CanRefreshTargets = state.CanRefreshTargets;
        UpdateSendFiles(state.SendFiles);
        SendSelectionSize = state.SendSelectionSize;
        OfferFileCount = state.OfferFileCount;
        OfferSize = state.OfferSize;
        UpdateOfferPreview(state.OfferPreviewPath);

        // Native activity is independent of byte counts: a cached 99% must not
        // keep looking like data transfer while waiting for the peer or Wi-Fi.
        var progress = state.Progress.GetValueOrDefault();
        UpdateProgress(state.Activity, state.Progress.HasValue, progress.Processed, progress.Total);
        Changed();
    }

    private void UpdateOfferPreview(string path)
    {
        if (path == offerPreviewPath) return;
        offerPreviewPath = path;
        OfferPreview = null;
        if (path.Length != 0 && !loadingOfferPreview) _ = LoadOfferPreview();
    }

    private async Task LoadOfferPreview()
    {
        loadingOfferPreview = true;
        try
        {
            while (offerPreviewPath.Length != 0)
            {
                var path = offerPreviewPath;
                var preview = await Task.Run(() => OfferPreviewDecoder.Decode(path));
                if (path != offerPreviewPath) continue;
                OfferPreview = preview;
                Changed(nameof(OfferPreview));
                break;
            }
        }
        finally { loadingOfferPreview = false; }
    }

    private void UpdateProgress(TransferActivity activity, bool known, ulong processed, ulong total)
    {
        IsStagePending = activity is TransferActivity.AwaitingCompletion or TransferActivity.Restoring or TransferActivity.Stopping;
        HasProgress = activity == TransferActivity.Transferring && known && total > 0;
        ShowBusyRing = activity != TransferActivity.None && !HasProgress;
        if (!HasProgress) {
            samples.Clear(); transferEta.Reset(); ProgressValue = 0;
            ProgressPercent = TransferredText = SpeedText = RemainingText = "";
            return;
        }
        var now = Stopwatch.GetElapsedTime(0);
        if (samples.Count > 0 && processed < samples.Last().Bytes) samples.Clear();
        samples.Enqueue((now, processed));
        while (samples.Count > 2 && (now - samples.Peek().At).TotalSeconds > SpeedWindowSeconds) samples.Dequeue();
        // Completion is confirmed by the peer's response, so the estimate stops at 99%.
        var percent = Math.Min(99, (int)(processed * 100 / total));
        ProgressValue = percent;
        ProgressPercent = $"{percent}%";
        TransferredText = $"{FormatBytes(processed)}/{FormatBytes(total)}";
        var remaining = transferEta.Update(now.TotalSeconds, processed, total);
        RemainingText = remaining.HasValue ? UiText.ApproximateDuration((long)Math.Ceiling(remaining.Value)) : "";
        SpeedText = "";
        var first = samples.Peek();
        var seconds = (now - first.At).TotalSeconds;
        if (seconds >= 1 && processed > first.Bytes)
        {
            var speed = (processed - first.Bytes) / seconds;
            SpeedText = UiText.Speed(FormatBytes((ulong)speed));
        }
    }

    internal static string FormatBytes(ulong bytes) => bytes switch
    {
        < 1024 => $"{bytes}B",
        < 1024 * 1024 => $"{bytes / 1024.0:F1}KiB",
        _ => $"{bytes / (1024.0 * 1024.0):F1}MiB",
    };
}
