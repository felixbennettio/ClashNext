using Microsoft.UI.Xaml;
using Microsoft.UI.Windowing;
using global::Windows.Graphics;
using Forms = System.Windows.Forms;

namespace ClashNext.Instrument;

public sealed partial class TrayWindow : Window
{
    private readonly MainWindow owner;
    internal FrameworkElement Root => Surface;
    internal TrayWindow(MainWindow owner)
    {
        InitializeComponent(); this.owner = owner;
        var presenter = (OverlappedPresenter)AppWindow.Presenter;
        presenter.SetBorderAndTitleBar(true, false); presenter.IsResizable = false;
        presenter.IsAlwaysOnTop = true;
        AppWindow.IsShownInSwitchers = false;
        AppWindow.Closing += (_, e) => { e.Cancel = true; AppWindow.Hide(); };
        Activated += (_, e) => { if (e.WindowActivationState == WindowActivationState.Deactivated) AppWindow.Hide(); };
    }
    internal void ShowAtTray()
    {
        var area = Forms.Screen.FromPoint(Forms.Cursor.Position).WorkingArea;
        AppWindow.MoveAndResize(new RectInt32(area.Right - 408, area.Bottom - 392, 400, 384));
        AppWindow.Show(); Activate();
    }
    internal void Update(string summary, bool live, bool owned, bool pending, bool busy, bool chosen)
    {
        Reading.Text = summary;
        RuntimeButton.Content = live ? "Stop local proxy" : "Start local proxy";
        RuntimeButton.IsEnabled = chosen && !busy;
        ProxyButton.Content = owned || pending ? "Restore user proxy" : "Enable user proxy…";
        ProxyButton.IsEnabled = !busy && (owned || pending || live);
    }
    private void OpenConsole(object sender, RoutedEventArgs args) { AppWindow.Hide(); owner.AppWindow.Show(); owner.Activate(); }
    private void Toggle(object sender, RoutedEventArgs args) => owner.ToggleRuntime(sender, args);
    private void SystemToggle(object sender, RoutedEventArgs args) { OpenConsole(sender, args); owner.ToggleSystem(sender, args); }
}
