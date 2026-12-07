using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using global::Windows.Graphics;
using global::Windows.Storage.Pickers;
using Forms = System.Windows.Forms;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow : Window
{
    private readonly Runtime runtime = new();
    private readonly GuardClient guard = new();
    private readonly TrayWindow tray;
    private readonly Forms.NotifyIcon icon;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly bool smoke = Environment.GetCommandLineArgs() is [_, "--ci-capture", _, _, _, _];
    private JsonObject? sample;
    private string? profilePath;
    private string identity = "No profile selected";
    private bool busy, quitting, hadRuntime;
    private sealed record Choice(string Key, string Label) { public override string ToString() => Label; }

    public MainWindow()
    {
        InitializeComponent();
        AppWindow.Resize(new SizeInt32(840, 960));
        Modes.ItemsSource = new[] { "rule", "global", "direct" };
        tray = new(this);
        icon = new Forms.NotifyIcon { Icon = System.Drawing.SystemIcons.Application, Text = "ClashNext · Local proxy", Visible = true };
        icon.MouseClick += (_, _) => DispatcherQueue.TryEnqueue(() => tray.ShowAtTray());
        AppWindow.Closing += (window, e) => { e.Cancel = !quitting; if (!quitting) _ = Quit(); };
        Surface.Loaded += Loaded;
        timer.Tick += async (_, _) => { if (!busy && !quitting) await Action(Refresh, false); };
        Paint();
    }
    private async void Loaded(object sender, RoutedEventArgs e)
    {
        Surface.Loaded -= Loaded;
        if (smoke) { await CaptureSmoke(); return; }
        await Action(guard.Restore); timer.Start();
    }
    private async Task Action(Func<Task> work, bool clear = true)
    {
        if (busy || quitting) return;
        busy = true; if (clear) Notice.Text = ""; PaintControls();
        try { await work(); }
        catch { Notice.Text = GuardClient.Pending ? "User proxy restore pending. Close other consoles and check Windows proxy settings before retrying." : "Request failed. Check the profile or retry the local runtime."; }
        finally { busy = false; PaintControls(); }
    }
    private async Task PickProfile(string path)
    {
        // Hold a read-only share across hashing and startup in StartVerified too.
        using var file = File.OpenRead(path);
        if (file.Length is < 1 or > 8388608) throw new InvalidDataException();
        identity = $"{Path.GetExtension(path).TrimStart('.').ToUpperInvariant()} · SHA-256 {Convert.ToHexString(await SHA256.HashDataAsync(file))[..12]}";
        profilePath = path; Profile.Text = identity;
    }
    private async void Choose(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var picker = new FileOpenPicker();
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(this));
        foreach (string extension in new[] { ".yaml", ".yml", ".conf", ".json" }) picker.FileTypeFilter.Add(extension);
        var file = await picker.PickSingleFileAsync(); if (file != null) await PickProfile(file.Path);
    });
    private async Task StartVerified(bool sandbox)
    {
        using var stable = File.OpenRead(profilePath!);
        await PickProfile(profilePath!);
        await runtime.Start(profilePath!, sandbox); hadRuntime = true;
        await Refresh();
    }
    internal async void ToggleRuntime(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (hadRuntime) { await guard.Restore(); runtime.Dispose(); hadRuntime = false; Route.Text = "Awaiting target"; await Refresh(); }
        else if (profilePath != null) await StartVerified(false);
    });
    internal async void ToggleSystem(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (smoke) return;
        if (guard.Active || GuardClient.Pending) { await guard.Restore(); return; }
        if (!runtime.Running) return;
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, Title = "Use this local proxy for this account?",
            Content = $"Windows Internet Settings will use {runtime.Listener}. Your previous LAN proxy configuration will be restored when you stop or quit.",
            PrimaryButtonText = "Enable user proxy", CloseButtonText = "Cancel", DefaultButton = ContentDialogButton.Close };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary) { await runtime.Snapshot(); await guard.Enable(runtime); }
    });
    private async Task Refresh()
    {
        if (hadRuntime && !runtime.Running)
        {
            try { await guard.Restore(); }
            finally { runtime.Dispose(); hadRuntime = false; sample = null; Route.Text = "Awaiting target"; Notice.Text = "Local runtime exited."; Paint(); }
        }
        try { sample = runtime.Running ? await runtime.Snapshot() : null; }
        catch { sample = null; Route.Text = "Snapshot unavailable"; throw; }
        finally { Paint(); }
    }
    private void Paint()
    {
        var s = sample;
        Status.Text = s == null ? (runtime.Running ? "Live snapshot unavailable" : "Stopped") : $"Listening · {runtime.Listener} · {(string?)s["mode"]} mode · {DateTimeOffset.FromUnixTimeMilliseconds((long)s["sampled_unix_ms"]!).ToLocalTime():HH:mm:ss}";
        Healthy.Visibility = s != null ? Visibility.Visible : Visibility.Collapsed;
        Stale.Visibility = s == null && runtime.Running ? Visibility.Visible : Visibility.Collapsed;
        Stopped.Visibility = !runtime.Running ? Visibility.Visible : Visibility.Collapsed;
        Inbound.Text = Number(s?["counts"]?["active_connections"]);
        Rules.Text = Number(s?["rule_count"]) + " rules\nμs unavailable";
        var chains = s?["connections"]?.AsArray().FirstOrDefault()?["chains"]?.AsArray();
        Chain.Text = chains is { Count: > 0 } ? string.Join(" → ", chains.Select(n => Alias((string?)n, "Node"))) : "—";
        Traffic.Text = $"↑ {Number(s?["traffic"]?["up_bps"])} B/s     ↓ {Number(s?["traffic"]?["down_bps"])} B/s";
        Totals.Text = $"Uploaded {Number(s?["traffic"]?["bytes_uploaded"])} B · Downloaded {Number(s?["traffic"]?["bytes_downloaded"])} B";
        if (s == null) Modes.SelectedItem = null;
        if (!Modes.IsDropDownOpen && Modes.SelectedItem == null) Modes.SelectedItem = (string?)s?["mode"];
        var groups = s?["group_order"]?.AsArray().Select(n => (string)n!).ToArray() ?? Array.Empty<string>();
        if (!groups.SequenceEqual(Groups.Items.OfType<Choice>().Select(c => c.Key)))
        {
            Groups.ItemsSource = groups.Select(n => new Choice(n, Alias(n, "Group"))).ToArray(); Groups.SelectedIndex = groups.Length == 0 ? -1 : 0;
        }
        MembersForGroup(false); PaintControls();
    }
    private void GroupChanged(object sender, SelectionChangedEventArgs e) => MembersForGroup(true);
    private void MembersForGroup(bool reset)
    {
        var group = Groups.SelectedItem is Choice g ? sample?["groups"]?[g.Key] : null;
        var names = group?["all"]?.AsArray().Select(n => (string)n!).ToArray() ?? Array.Empty<string>();
        var current = (string?)group?["now"];
        if (reset || !names.SequenceEqual(Members.Items.OfType<Choice>().Select(c => c.Key)))
        {
            Members.ItemsSource = names.Select(n => new Choice(n, Alias(n, "Node"))).ToArray();
            Members.SelectedIndex = Array.IndexOf(names, current);
        }
        var node = current == null ? null : sample?["nodes"]?[current];
        Metrics.Text = $"Selected {Alias(current, "Node")} · handshake {Number(node?["handshake_rtt_ms"])} ms · probe {Number(node?["probe_rtt_ms"])} ms · EWMA {Number(node?["ewma_rtt_ms"])} ms";
        Metrics.Text += "\nExit observation · " + ((string?)node?["exit_observation"]?["exit_ip"] is string ip && System.Net.IPAddress.TryParse(ip, out _) ? ip : "—");
    }
    private void PaintControls()
    {
        bool live = runtime.Running, owned = guard.Active, pending = !smoke && GuardClient.Pending;
        Run.Content = hadRuntime ? "Stop local proxy" : "Start local proxy";
        Run.IsEnabled = !busy && profilePath != null; Pick.IsEnabled = !busy && !hadRuntime;
        RoutingControls.IsHitTestVisible = TraceControls.IsHitTestVisible = !busy && sample != null;
        SystemControl.IsEnabled = !busy && !smoke && (owned || pending || (live && sample != null));
        SystemControl.Content = owned || pending ? "Restore user proxy" : "Enable user proxy…";
        Integration.Text = owned ? $"Enabled by ClashNext · {runtime.Listener}" : pending ? "Restoration pending" : "Unmanaged · current Windows settings retained";
        var group = Groups.SelectedItem as Choice;
        var member = group == null ? null : (string?)sample?["groups"]?[group.Key]?["now"];
        tray.Update($"{identity}\n{Status.Text}\n{group?.Label ?? "—"} → {Alias(member, "Node")}\n{Traffic.Text}\n{Integration.Text}", live, owned, pending, busy, profilePath != null);
    }
    private async void ChangeMode(object sender, RoutedEventArgs e) => await Action(async () =>
    { if (Modes.SelectedItem is string mode) { await runtime.Mode(mode); Route.Text = "Awaiting target"; await Refresh(); } });
    private async void SelectMember(object sender, RoutedEventArgs e) => await Action(async () =>
    { if (Groups.SelectedItem is Choice g && Members.SelectedItem is Choice m) { await runtime.Select(g.Key, m.Key); Route.Text = "Awaiting target"; await Refresh(); } });
    private async void TraceTarget(object sender, RoutedEventArgs e) => await Action(async () =>
    { Route.Text = "Awaiting decision"; Route.Text = Presentation.Trace(await runtime.Trace(Target.Text.Trim())); });
    private void ShowTray(object sender, RoutedEventArgs e) { AppWindow.Hide(); tray.ShowAtTray(); }
    private async Task Quit()
    {
        if (busy || quitting) return;
        await Action(async () =>
        {
            if (!smoke) await guard.Restore();
            runtime.Dispose(); timer.Stop(); icon.Visible = false; icon.Dispose(); quitting = true;
            Application.Current.Exit();
        });
    }
}
