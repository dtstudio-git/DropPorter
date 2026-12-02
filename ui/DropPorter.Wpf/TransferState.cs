namespace DropPorter.Wpf;

internal sealed record TransferState
{
    internal TransferState WithPendingSendFiles(IReadOnlyList<string> paths) => this with
    {
        SendFiles = paths, SendSelectionSize = paths.Count == 0 ? "" : UiText.CheckingSize, CanAct = false,
        ResultTitle = "", ResultDetail = "", RestorationText = "", Details = "",
        Status = Activity == TransferActivity.None ? "" : Status,
    };
    internal string FilePath { get; init; } = "";
    internal string Status { get; init; } = "";
    internal string Details { get; init; } = "";
    internal string Peer { get; init; } = "";
    internal string Action { get; init; } = "";
    internal string Cancel { get; init; } = "";
    internal bool CanChoose { get; init; }
    internal bool CanAct { get; init; }
    internal bool CanCancel { get; init; }
    internal bool CanSelect { get; init; }
    internal bool CanOpenFile { get; init; }
    internal bool CanOpenFolder { get; init; }
    internal bool CanRefreshTargets { get; init; }
    internal IReadOnlyList<(string Label, string Address)> Targets { get; init; } = [];
    internal IReadOnlyList<string> SavedFiles { get; init; } = [];
    internal IReadOnlyList<string> SendFiles { get; init; } = [];
    internal string SendSelectionSize { get; init; } = "";
    internal int Selected { get; init; } = -1;
    internal bool IsIncoming { get; init; }
    internal int OfferFileCount { get; init; }
    internal string OfferSize { get; init; } = "";
    internal string OfferPreviewPath { get; init; } = "";
    internal string ResultTitle { get; init; } = "";
    internal string ResultDetail { get; init; } = "";
    internal string RestorationText { get; init; } = "";
    internal bool ShowDriverHelp { get; init; }
    internal bool ShowSearchHelp { get; init; }
    internal TransferActivity Activity { get; init; }
    internal (ulong Processed, ulong Total)? Progress { get; init; }
}
