using System;
using System.Linq;
using Microsoft.UI.Xaml.Controls;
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
    internal void SetAccent(Microsoft.UI.Xaml.Media.Brush brush) => Brand.Foreground = brush;
    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "GetDpiForWindow")]
    private static extern uint SystemDpi(IntPtr window);
    internal void ShowAtTray()
    {
        var area = Forms.Screen.FromPoint(Forms.Cursor.Position).WorkingArea;
        var scale = (double)SystemDpi(WinRT.Interop.WindowNative.GetWindowHandle(this)) / 96;
        int width = Math.Min(area.Width - 16, (int)(400 * scale));
        int height = Math.Min(area.Height - 16, (int)(540 * scale));
        AppWindow.MoveAndResize(new RectInt32(area.Right - width - 8, area.Bottom - height - 8, width, height));
        AppWindow.Show(); Activate();
    }
    internal void Update(string summary, bool live, bool owned, bool pending, bool busy, bool chosen)
    {
        Reading.Text = summary;
        RuntimeButton.Content = live ? "停止本地代理" : "启动本地代理";
        RuntimeButton.IsEnabled = chosen && !busy;
        ProxyButton.Content = owned || pending ? "恢复系统代理" : "启用系统代理…";
        ProxyButton.IsEnabled = !busy && (owned || pending || live);
    }
    internal void Routing(string? mode, string? group, (string Key, string Label)[] members, bool enabled)
    {
        foreach (Button button in ModeButtons.Children.OfType<Button>())
            button.IsEnabled = enabled && (string)button.Tag != mode;
        Choices.Children.Clear();
        if (group == null) return;
        foreach (var member in members.Take(8))
        {
            var button = new Button { Content = member.Label, IsEnabled = enabled };
            button.Click += async (_, _) => await owner.TrayMember(group, member.Key);
            Choices.Children.Add(button);
        }
    }
    private async void ModeClick(object sender, RoutedEventArgs args) => await owner.TrayMode((string)((Button)sender).Tag);
    private void PageClick(object sender, RoutedEventArgs args) { AppWindow.Hide(); owner.OpenPage(int.Parse((string)((Button)sender).Tag)); }
    private async void ExitClick(object sender, RoutedEventArgs args) { OpenConsole(sender, args); await owner.Quit(); }
    private void OpenConsole(object sender, RoutedEventArgs args) { AppWindow.Hide(); owner.AppWindow.Show(); owner.Activate(); }
    private void Toggle(object sender, RoutedEventArgs args) => owner.ToggleRuntime(sender, args);
    private void SystemToggle(object sender, RoutedEventArgs args) { OpenConsole(sender, args); owner.ToggleSystem(sender, args); }
}
