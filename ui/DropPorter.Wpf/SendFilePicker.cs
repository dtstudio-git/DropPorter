using Forms = System.Windows.Forms;

namespace DropPorter.Wpf;

internal static class SendFilePicker
{
    private sealed record Owner(nint Handle) : Forms.IWin32Window;

    internal static Task ShowAsync(nint owner, Func<string[], Task> onAccepted)
    {
        // The Shell can keep ShowDialog blocked after hiding the picker. Give it its own
        // STA so the owner's dispatcher can display thumbnails as soon as each is ready.
        var closed = new TaskCompletionSource<Task>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                Task selection = Task.CompletedTask;
                using (var dialog = new Forms.OpenFileDialog { Multiselect = true, CheckFileExists = false })
                {
                    dialog.FileOk += (_, _) => selection = onAccepted(dialog.FileNames);
                    dialog.ShowDialog(new Owner(owner));
                }
                closed.SetResult(selection);
            }
            catch (Exception error) { closed.SetException(error); }
        }) { IsBackground = true, Name = "DropPorter file picker" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return closed.Task.Unwrap();
    }
}
