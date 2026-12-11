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
    private readonly System.Drawing.Icon? ownedIcon;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly bool smoke = Environment.GetCommandLineArgs() is [_, "--ci-capture", _, _, _, _];
    private JsonObject? sample;
    private string? profilePath, reviewedHash, ruleStore;
    private string identity = "尚未选择配置";
    private bool busy, quitting, hadRuntime;
    private sealed record Choice(string Key, string Label) { public override string ToString() => Label; }

    public MainWindow()
    {
        InitializeComponent();
        AppWindow.Resize(new SizeInt32(1160, 820));
        Modes.ItemsSource = new[] { "rule", "global", "direct" };
        tray = new(this);
        LoadTheme(); ((RadioButton)Nav.Children[0]).IsChecked = true;
        ownedIcon = ExtractApplicationIcon();
        icon = new Forms.NotifyIcon { Icon = ownedIcon ?? System.Drawing.SystemIcons.Application, Text = "ClashNext / Local proxy", Visible = true };
        icon.MouseClick += (_, _) => DispatcherQueue.TryEnqueue(() => tray.ShowAtTray());
        AppWindow.Closing += (window, e) => { e.Cancel = !quitting; if (!quitting) _ = Quit(); };
        Surface.Loaded += Loaded;
        timer.Tick += async (_, _) => { if (!busy && !quitting) await Action(Refresh, false); };
        Paint();
    }
    private static System.Drawing.Icon? ExtractApplicationIcon()
    {
        if (Environment.ProcessPath is not string path) return null;
        try { return System.Drawing.Icon.ExtractAssociatedIcon(path); }
        catch (Exception error) when (error is IOException or ArgumentException or UnauthorizedAccessException or System.Runtime.InteropServices.ExternalException) { return null; }
    }
    private void DisposeTrayIcon()
    {
        icon.Visible = false;
        icon.Dispose();
        ownedIcon?.Dispose();
    }
    private async void Loaded(object sender, RoutedEventArgs e)
    {
        Surface.Loaded -= Loaded;
        if (smoke) { await CaptureSmoke(); return; }
        await Action(async () => { await guard.Restore(); RecoverCache(); }); timer.Start();
    }
    private async Task Action(Func<Task> work, bool clear = true)
    {
        if (busy || quitting) return;
        busy = true; if (clear) Notice.Text = ""; PaintControls();
        try { await work(); }
        catch { Notice.Text = GuardClient.Pending ? "系统代理等待恢复。请检查 Windows 代理设置后重试。" : "操作失败，请检查配置或重试。"; }
        finally { busy = false; PaintControls(); }
    }
    private async Task PickProfile(string path)
    {
        // Hold a read-only share across hashing and startup in StartVerified too.
        using var file = File.OpenRead(path);
        if (file.Length is < 1 or > 8388608) throw new InvalidDataException();
        reviewedHash = Convert.ToHexString(await SHA256.HashDataAsync(file));
        identity = $"{Format(path)} · SHA-256 {reviewedHash[..12]}";
        ruleStore = null; RuleReceipt.Text = "尚未为此配置启用签名规则。";
        profilePath = path; Profile.Text = identity;
    }
    private async void Choose(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var picker = new FileOpenPicker();
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(this));
        foreach (string extension in new[] { ".yaml", ".yml", ".conf", ".json" }) picker.FileTypeFilter.Add(extension);
        var file = await picker.PickSingleFileAsync(); if (file != null) await Preview(file.Path);
    });
    private async Task StartVerified(bool sandbox)
    {
        using var stable = File.OpenRead(profilePath!);
        if (Convert.ToHexString(await SHA256.HashDataAsync(stable)) != reviewedHash) throw new InvalidDataException();
        if (!double.IsFinite(Port.Value) || Port.Value != Math.Truncate(Port.Value)) throw new InvalidDataException();
        await runtime.Start(profilePath!, sandbox, checked((int)Port.Value), ruleStore); hadRuntime = true;
        await Refresh();
    }
    internal async void ToggleRuntime(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (hadRuntime) { await guard.Restore(); runtime.Dispose(); hadRuntime = false; Route.Text = "等待查询"; await Refresh(); }
        else if (profilePath != null) await StartVerified(false);
    });
    internal async void ToggleSystem(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        if (smoke) return;
        if (guard.Active || GuardClient.Pending) { await guard.Restore(); return; }
        if (!runtime.Running) return;
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "为当前用户启用本地代理？",
            Content = $"Windows 将使用 {runtime.Listener}。停止或退出时将恢复之前的局域网代理配置。",
            PrimaryButtonText = "启用系统代理", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary) { await runtime.Snapshot(); await guard.Enable(runtime); }
    });
    private async Task Refresh()
    {
        if (hadRuntime && !runtime.Running)
        {
            try { await guard.Restore(); }
            finally { runtime.Dispose(); hadRuntime = false; sample = null; Route.Text = "等待查询"; Notice.Text = "本地内核已退出。"; Paint(); }
        }
        try { sample = runtime.Running ? await runtime.Snapshot() : null; }
        catch { sample = null; Route.Text = "快照不可用"; throw; }
        finally { Paint(); }
    }
    private void Paint()
    {
        var s = sample;
        if (s != null)
            Status.Text = $"监听中 / {runtime.Listener} / {DateTimeOffset.FromUnixTimeMilliseconds((long)s["sampled_unix_ms"]!).ToLocalTime():HH:mm:ss}";
        else if (runtime.Running)
            Status.Text = "快照不可用";
        HeroMode.Text = ((string?)s?["mode"])?.ToUpperInvariant() ?? "—";
        HeroConnections.Text = Number(s?["counts"]?["active_connections"]);
        HeroRules.Text = Number(s?["rule_count"]);
        var chains = s?["connections"]?.AsArray().OrderByDescending(c => (ulong?)c?["started_unix_ms"]).FirstOrDefault()?["chains"]?.AsArray();
        Chain.Text = chains is { Count: > 0 } ? "最近活动连接的路由 / " + string.Join(" → ", chains.Select(n => Alias((string?)n, "Node"))) : "有活动连接时将在此显示最近的路由。";
        Traffic.Text = $"↑ {Number(s?["traffic"]?["up_bps"])} B/s / ↓ {Number(s?["traffic"]?["down_bps"])} B/s";
        Totals.Text = $"已上传 {Number(s?["traffic"]?["bytes_uploaded"])} B / 已下载 {Number(s?["traffic"]?["bytes_downloaded"])} B";
        if (s == null) Modes.SelectedItem = null;
        if (!Modes.IsDropDownOpen && Modes.SelectedItem == null) Modes.SelectedItem = (string?)s?["mode"];
        var groups = s?["group_order"]?.AsArray().Select(n => (string)n!).ToArray() ?? Array.Empty<string>();
        if (!groups.SequenceEqual(Groups.Items.OfType<Choice>().Select(c => c.Key)))
        {
            Groups.ItemsSource = groups.Select(n => new Choice(n, Alias(n, "Group"))).ToArray(); Groups.SelectedIndex = groups.Length == 0 ? -1 : 0;
        }
        MembersForGroup(false); PaintDashboard(); PaintControls();
    }
    private void GroupChanged(object sender, SelectionChangedEventArgs e) { MembersForGroup(true); PaintNodes(); }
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
        Metrics.Text = $"已选 {Alias(current, "Node")} · 握手 {Number(node?["handshake_rtt_ms"])} ms · 端到端 {Number(node?["probe_rtt_ms"])} ms · EWMA {Number(node?["ewma_rtt_ms"])} ms";
        ExitReading.Text = EndpointObservation(node);
    }
    private void PaintControls()
    {
        bool live = runtime.Running, owned = guard.Active, pending = !smoke && GuardClient.Pending;
        if (!live)
            Status.Text = profilePath == null ? "请选择配置文件后启动本地代理。" : "配置已就绪，可以启动本地代理。";
        Run.Content = hadRuntime ? "停止本地代理" : "启动本地代理";
        Run.IsEnabled = !busy && profilePath != null; Pick.IsEnabled = Fetch.IsEnabled = !busy && !hadRuntime; EditCopy.IsEnabled = !busy && !hadRuntime && profilePath != null; Doctor.IsEnabled = !busy && profilePath != null; Port.IsEnabled = !busy && !hadRuntime;
        Install.IsEnabled = !busy && profilePath != null && !hadRuntime;
        ApplyMode.IsEnabled = ApplyMember.IsEnabled = TraceButton.IsEnabled = Modes.IsEnabled = Groups.IsEnabled = Members.IsEnabled = !busy && sample != null;
        RoutingControls.IsHitTestVisible = !busy && sample != null;
        Probe.IsEnabled = !busy && sample != null && GroupNodes().Length > 0;
        SystemControl.IsEnabled = !busy && !smoke && (owned || pending || (live && sample != null));
        SystemControl.Content = owned || pending ? "恢复系统代理" : "启用系统代理…";
        Integration.Text = owned ? $"ClashNext 已接管 / {runtime.Listener}" : pending ? "等待恢复" : "未接管 / 沿用 Windows 设置";
        var group = Groups.SelectedItem as Choice;
        var member = group == null ? null : (string?)sample?["groups"]?[group.Key]?["now"];
        tray.Routing((string?)sample?["mode"], group?.Key, Members.Items.OfType<Choice>().Select(c => (c.Key, c.Label)).ToArray(), !busy && sample != null);
        tray.Update($"{identity}\n{Status.Text}\n路由模式 / {HeroMode.Text}\n{group?.Label ?? "—"} → {Alias(member, "Node")}\n{Traffic.Text}\n{Integration.Text}", live, owned, pending, busy, profilePath != null);
    }
    internal Task TrayMode(string mode) => Action(async () => { await runtime.Mode(mode); Modes.SelectedItem = mode; Route.Text = "等待查询"; await Refresh(); });
    internal Task TrayMember(string group, string key) => Action(async () => { await runtime.Select(group, key); Route.Text = "等待查询"; await Refresh(); MembersForGroup(true); });
    private async void ChangeMode(object sender, RoutedEventArgs e) => await Action(async () =>
    { if (Modes.SelectedItem is string mode) { await runtime.Mode(mode); Route.Text = "等待查询"; await Refresh(); } });
    private async void SelectMember(object sender, RoutedEventArgs e) => await Action(async () =>
    { if (Groups.SelectedItem is Choice g && Members.SelectedItem is Choice m) { await runtime.Select(g.Key, m.Key); Route.Text = "等待查询"; await Refresh(); } });
    private async void TraceTarget(object sender, RoutedEventArgs e) => await Action(async () =>
    { Route.Text = "正在查询"; Route.Text = Presentation.Trace(await runtime.Trace(Target.Text.Trim())); });
    private void ShowTray(object sender, RoutedEventArgs e) { AppWindow.Hide(); tray.ShowAtTray(); }
    internal async Task Quit()
    {
        if (busy || quitting) return;
        await Action(async () =>
        {
            if (!smoke) await guard.Restore();
            runtime.Dispose(); ClearSubscription(); timer.Stop(); DisposeTrayIcon(); quitting = true;
            Application.Current.Exit();
        });
    }
}
