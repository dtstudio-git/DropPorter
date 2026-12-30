using System.ComponentModel;
using System.Diagnostics;

namespace DropPorter.Wpf;

internal sealed class WifiRecovery
{
    private string request = "";
    private bool snoozed;
    private Task<string>? initialScan;

    internal void EnsureInitialScan() => initialScan ??= Task.Run(() =>
    {
        Native.DD_RemoveUnusedRequests();
        return Native.FindPendingWifiRecovery();
    });
    internal bool InitialScanReady => initialScan is { IsCompleted: true };

    internal bool IsRunning { get; private set; }
    internal bool IsTransferActive { get; private set; }
    internal bool IsRestoringKeptRadio { get; private set; }
    internal bool IsRestoring => IsRestoringKeptRadio || IsRunning;
    internal bool HasVisibleRequest => request.Length != 0 && !snoozed;
    internal bool ShowDriverHelp { get; private set; }
    internal string Message { get; private set; } = "";

    internal void RefreshRequest(nint session)
    {
        initialScan = null;
        SetRequest(Native.Text(session, TransferMode.Send, TextField.RecoveryRequestPath));
    }

    private void SetRequest(string next)
    {
        if (request == next) return;
        request = next;
        Message = "";
        ShowDriverHelp = false;
        snoozed = false;
    }

    internal void RefreshTransferState(nint session)
    {
        var transferActive = Native.DD_Value(session, TransferMode.Send, ValueKind.TransferActive) == 1;
        // A transfer or device refresh supersedes the startup snapshot.
        if (transferActive) initialScan = null;
        if (initialScan is { IsCompleted: true } scan)
        {
            initialScan = null;
            if (scan.IsCompletedSuccessfully) SetRequest(scan.Result);
            else RefreshRequest(session);
        }
        if (IsTransferActive && !transferActive)
        {
            RefreshRequest(session);
            Message = "";
            ShowDriverHelp = false;
        }
        IsTransferActive = transferActive;
    }

    internal void RefreshRestoringState(nint session)
    {
        if (session == 0) return;
        IsRestoringKeptRadio = Native.DD_Value(session, TransferMode.Send, ValueKind.RestoringRadio) == 1;
        if (IsRestoringKeptRadio) ShowDriverHelp = false;
    }

    private bool CanResolve(nint session, bool invoking) =>
        session != 0 && !invoking && !IsRunning && HasVisibleRequest &&
        Native.DD_Value(session, TransferMode.Send, ValueKind.TransferActive) == 0;

    internal bool Dismiss(nint session, bool invoking)
    {
        if (!CanResolve(session, invoking)) return false;
        snoozed = true;
        return true;
    }

    internal async Task RestoreAsync(nint session, bool invoking, Action updateNotice, Action refresh)
    {
        if (!CanResolve(session, invoking)) return;
        var recoveryRequest = request;
        var runtime = Native.Text(session, TransferMode.Send, TextField.RuntimePath);
        ShowDriverHelp = false;
        if (runtime.Length == 0)
        {
            Message = UiText.WifiRecoveryStartError;
            updateNotice();
            return;
        }

        IsRunning = true;
        Message = UiText.WifiRecoveryInProgress;
        updateNotice();
        var failed = Native.Text(session, TransferMode.Send, TextField.RecoveryFailureMessage);
        try
        {
            var start = new ProcessStartInfo(runtime) { UseShellExecute = true, Verb = "runas" };
            start.ArgumentList.Add("--recover");
            start.ArgumentList.Add(recoveryRequest);
            using var process = Process.Start(start);
            if (process is null) { Message = failed; return; }
            await process.WaitForExitAsync();
            var exitCode = process.ExitCode;
            if (exitCode != 0)
            {
                Native.DD_Command(session, TransferMode.Send, BridgeCommand.RecordRecoveryFailure, recoveryRequest, exitCode);
                RefreshRequest(session);
                if (request != recoveryRequest)
                {
                    Message = "";
                    return;
                }
                Message = Native.Text(session, TransferMode.Send, TextField.RecoveryFailureMessage, exitCode);
                ShowDriverHelp = Native.DD_Value(session, TransferMode.Send, ValueKind.ShowRecoveryDriverHelp, exitCode) == 1;
                return;
            }

            Native.DD_Command(session, TransferMode.Send, BridgeCommand.RecordRecoveryCompleted, recoveryRequest, -1);
            RefreshRequest(session);
            Message = "";
        }
        catch (Win32Exception error) when (error.NativeErrorCode == 1223)
        {
            Message = UiText.WifiRecoveryCancelled;
        }
        catch (Exception error) when (error is Win32Exception or InvalidOperationException)
        {
            Message = failed;
        }
        finally
        {
            IsRunning = false;
            refresh();
        }
    }
}
