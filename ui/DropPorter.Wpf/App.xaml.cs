using System.Globalization;
using System.Windows;
using System.Windows.Threading;
namespace DropPorter.Wpf;
internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // A notification can launch a new process after the previous window has closed.
        // A new process does not own that receive request.
        if (args.Any(arg => arg.StartsWith("----AppNotificationActivated:", StringComparison.Ordinal))) return 0;
        if (args.FirstOrDefault() == "--send") return RunApp();

        using var instance = new Mutex(false, "DropPorter.MainWindow", new NamedWaitHandleOptions
        {
            CurrentUserOnly = true,
            CurrentSessionOnly = true
        });

        try
        {
            if (!instance.WaitOne(0)) return 0;
        }
        catch (AbandonedMutexException)
        {
            // The previous UI thread exited without releasing the mutex. This thread now owns it.
        }

        try
        {
            var splash = new SplashScreen("DropPorter.png");
            splash.Show(autoClose: false);
            // Keep WPF's automatic close timing, but skip the layered-window fade.
            Dispatcher.CurrentDispatcher.InvokeAsync(() => splash.Close(TimeSpan.Zero), DispatcherPriority.Loaded);
            return RunApp();
        }
        finally { instance.ReleaseMutex(); }
    }

    private static int RunApp()
    {
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        if (e.Args.FirstOrDefault() == "--send")
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            base.OnStartup(e);
            RunSend(e.Args);
            return;
        }

        if (e.Args is ["--ui-language=en"])
            UiText.PreviewCulture = CultureInfo.GetCultureInfo("en-US");

        var placement = Task.Run(WindowPlacement.ReadSaved);
        // ThemeMode has already merged the Fluent theme; load ours after it so its styles can build on Fluent's.
        Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("pack://application:,,,/DropPorter;component/Theme.xaml", UriKind.Absolute) });
        base.OnStartup(e);
        new MainWindow(placement).Show();
    }

    private async void RunSend(string[] args)
    {
        try { Shutdown(await CommandLineSend.RunAsync(args)); }
        catch (Exception error) { Console.Error.WriteLine(error.Message); Shutdown(1); }
    }
}
