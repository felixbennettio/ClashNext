using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using ClashNext.Windows;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using global::Windows.Foundation;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private void ResizeHome(object sender, SizeChangedEventArgs e)
    {
        bool narrow = e.NewSize.Width < 560;
        RightTrack.Width = narrow ? new GridLength(0) : new GridLength(2, GridUnitType.Star);
        HomeGrid.ColumnSpacing = narrow ? 0 : 12;
        while (HomeGrid.RowDefinitions.Count < (narrow ? 4 : 2))
            HomeGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        Grid.SetColumn(TakeoverCard, narrow ? 0 : 1);
        Grid.SetRow(TakeoverCard, narrow ? 1 : 0);
        Grid.SetRow(GroupCard, narrow ? 2 : 1);
        Grid.SetColumn(ExitCard, narrow ? 0 : 1);
        Grid.SetRow(ExitCard, narrow ? 3 : 1);
        while (!narrow && HomeGrid.RowDefinitions.Count > 2) HomeGrid.RowDefinitions.RemoveAt(2);
    }

    internal void OpenPage(int index)
    {
        Nav.SelectedItem = Nav.MenuItems[index];
        AppWindow.Show(); Activate();
    }

    private void Jump(object sender, RoutedEventArgs e) => OpenPage(int.Parse((string)((Button)sender).Tag));

    private void Navigate(NavigationView sender, NavigationViewSelectionChangedEventArgs e)
    {
        if (SettingsPage == null || e.SelectedItem is not NavigationViewItem item) return;
        FrameworkElement[] pages = [Home, Policy, ConnectionsPage, Config, Advanced, SettingsPage];
        int selected = sender.MenuItems.IndexOf(item);
        for (int i = 0; i < pages.Length; i++) pages[i].Visibility = i == selected ? Visibility.Visible : Visibility.Collapsed;
        Heading.Text = (string)item.Content;
        HomeSubtitle.Visibility = Home.Visibility;
        Scroller.ChangeView(null, 0, null, true);
        PaintNodes(); PaintSessions();
    }

    private static string ThemeFile => Path.Combine(GuardClient.StateDirectory, "appearance");
    private void LoadTheme()
    {
        int index = 0;
        try { if (!smoke && File.Exists(ThemeFile)) int.TryParse(File.ReadAllText(ThemeFile), out index); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        ThemeChoice.SelectedIndex = Math.Clamp(index, 0, 2);
        int accent = 0;
        try { if (!smoke && File.Exists(ThemeFile + ".accent")) int.TryParse(File.ReadAllText(ThemeFile + ".accent"), out accent); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
        AccentChoice.SelectedIndex = Math.Clamp(accent, 0, 2);
    }
    private void ChangeTheme(object sender, SelectionChangedEventArgs e)
    {
        if (tray == null) return;
        int index = ThemeChoice.SelectedIndex;
        Surface.RequestedTheme = tray.Root.RequestedTheme = index switch { 1 => ElementTheme.Light, 2 => ElementTheme.Dark, _ => ElementTheme.Default };
        try { if (!smoke) File.WriteAllText(ThemeFile, index.ToString()); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { Notice.Text = "本次主题已应用，无法保存偏好。"; }
    }

    private void ChangeAccent(object sender, SelectionChangedEventArgs e)
    {
        var (color, name) = AccentChoice.SelectedIndex switch
        {
            1 => (Microsoft.UI.Colors.MediumPurple, "紫色"),
            2 => (Microsoft.UI.Colors.DarkCyan, "青色"),
            _ => (Microsoft.UI.Colors.RoyalBlue, "蓝色")
        };
        var brush = new SolidColorBrush(color);
        Upload.Stroke = brush;
        tray.SetAccent(brush); ChartLegend.Text = $"{name} ↑ 上传　绿色 ↓ 下载";
        try { if (!smoke) File.WriteAllText(ThemeFile + ".accent", AccentChoice.SelectedIndex.ToString()); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { Notice.Text = "本次强调色已应用，无法保存偏好。"; }
    }

    private static string EndpointObservation(JsonNode? node)
    {
        var obs = node?["exit_observation"];
        if (!IPAddress.TryParse((string?)obs?["exit_ip"], out var ip)) return "尚无出口观测";
        string? asn = (string?)obs?["asn"];
        if (asn?.StartsWith("AS", StringComparison.OrdinalIgnoreCase) == true) asn = asn[2..];
        return $"{ip} · {(uint.TryParse(asn, out var numeric) ? $"AS{numeric}" : "ASN —")}";
    }
    private void PaintDashboard()
    {
        var history = sample?["traffic"]?["history"]?.AsArray().TakeLast(60).ToArray() ?? [];
        var upload = new PointCollection(); var download = new PointCollection();
        double peak = history.Select(p => Math.Max((double?)p?["up_bps"] ?? 0, (double?)p?["down_bps"] ?? 0)).DefaultIfEmpty(0).Max();
        for (int i = 0; i < history.Length; i++)
        {
            var x = i * 400d / Math.Max(history.Length - 1, 1);
            double Y(string key) => 86 - 84 * ((double?)history[i]?[key] ?? 0) / Math.Max(1, peak);
            upload.Add(new Point(x, Y("up_bps"))); download.Add(new Point(x, Y("down_bps")));
        }
        Upload.Points = upload; Download.Points = download;
        var area = new PointCollection();
        if (download.Count > 1)
        {
            area.Add(new Point(0, 86));
            foreach (var point in download) area.Add(point);
            area.Add(new Point(400, 86));
        }
        DownloadArea.Points = area;
        ChartEmpty.Text = history.Length < 2 ? "等待速率采样" : peak == 0 ? "当前无流量" : "";
        CoreState.Text = runtime.Running ? "本地核心运行中" : "本地核心已停止";
        var groups = sample?["group_order"]?.AsArray();
        HomeGroups.Text = groups is { Count: > 0 }
            ? string.Join("\n", groups.Take(3).Select(g => $"{Alias((string?)g, "Group")}   →   {Alias((string?)sample?["groups"]?[(string)g!]?["now"], "Node")}"))
            : "暂无策略组";
        var takeover = sample?["takeover"]; var pool = takeover?["fake_ip_pool"];
        Diagnostics.Text = $"DNS · {((bool?)takeover?["dns_enabled"] switch { true => "已启用", false => "已关闭", _ => "—" })}\nIPv4 · {Number(pool?["ipv4_used"])} / {Number(pool?["ipv4_capacity"])}\nIPv6 · {Number(pool?["ipv6_used"])} / {Number(pool?["ipv6_capacity"])}";
        ListenerInfo.Text = "监听地址　" + (runtime.Listener ?? "—");
        PaintNodes(); PaintSessions();
    }
    private void FilterNodes(object sender, TextChangedEventArgs e) => PaintNodes();
    private void SortNodes(object sender, RoutedEventArgs e) => PaintNodes();
    private string[] GroupNodes() => Members.Items.OfType<Choice>().Select(x => x.Key).Where(k => sample?["nodes"]?[k] != null).ToArray();
    private void PaintNodes()
    {
        if (NodeCards == null || Policy.Visibility != Visibility.Visible) return;
        var nodes = GroupNodes().Select(k => (Key: k, Label: Alias(k, "Node"), Data: sample!["nodes"]![k]!))
            .Where(n => (n.Label + " " + (string?)n.Data["protocol"]).Contains(Search.Text, StringComparison.OrdinalIgnoreCase));
        if (Sort.IsChecked == true) nodes = nodes.OrderBy(n => (ulong?)n.Data["probe_rtt_ms"] ?? ulong.MaxValue);
        var visible = nodes.Take(90).ToArray();
        NodeCount.Text = $"匹配 {nodes.Count()} 个节点 · 显示 {visible.Length} 个";
        NodeCards.Children.Clear(); NodeCards.RowDefinitions.Clear();
        if (NodeCards.ColumnDefinitions.Count == 0) for (int i = 0; i < 3; i++) NodeCards.ColumnDefinitions.Add(new ColumnDefinition());
        for (int i = 0; i < visible.Length; i++)
        {
            var (key, label, data) = visible[i];
            var panel = new StackPanel { Spacing = 5 };
            panel.Children.Add(new TextBlock { Text = label, Style = (Style)Application.Current.Resources["Section"] });
            panel.Children.Add(new TextBlock { Text = ((string?)data["protocol"] ?? "—").ToUpperInvariant() });
            panel.Children.Add(new TextBlock { Text = $"端到端 {Number(data["probe_rtt_ms"])} ms\n握手 {Number(data["handshake_rtt_ms"])} ms\nEWMA {Number(data["ewma_rtt_ms"])} ms" });
            var card = new Border { Style = (Style)Application.Current.Resources["Module"], Child = panel };
            if (i % 3 == 0) NodeCards.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            Grid.SetRow(card, i / 3); Grid.SetColumn(card, i % 3); NodeCards.Children.Add(card);
        }
    }
    private async void ProbeNodes(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var nodes = GroupNodes(); int failed = 0;
        await Parallel.ForEachAsync(nodes, new ParallelOptions { MaxDegreeOfParallelism = 4 }, async (key, _) =>
        {
            try { await runtime.Probe(key); }
            catch { System.Threading.Interlocked.Increment(ref failed); }
        });
        await Refresh(); Notice.Text = $"已测试 {nodes.Length} 个节点，失败 {failed} 个。";
    });

    private sealed record Session(ulong Id, string Label, JsonNode Data) { public override string ToString() => Label; }
    private static string Host(JsonNode c)
    {
        var host = (string?)c["host"];
        return Uri.CheckHostName(host) != UriHostNameType.Unknown && !string.IsNullOrEmpty(host) ? host : "—";
    }
    private void PaintSessions()
    {
        if (ConnectionsPage.Visibility != Visibility.Visible) return;
        ulong? selected = (Sessions.SelectedItem as Session)?.Id;
        var rows = sample?["connections"]?.AsArray().OfType<JsonObject>().Select(c => new Session((ulong)c["id"]!,
            $"{Host(c)}:{Number(c["destination_port"])}  ·  {c["network"]}\n规则 #{Number(c["rule_index"])}   ↑ {Number(c["upload"])} B   ↓ {Number(c["download"])} B", c)).ToArray() ?? [];
        Sessions.ItemsSource = rows; Sessions.SelectedItem = rows.FirstOrDefault(r => r.Id == selected) ?? rows.FirstOrDefault();
        SessionHint.Text = sample == null ? "暂无实时快照" : $"{rows.Length} 个活动连接";
        PaintDetail();
    }
    private void Inspect(object sender, SelectionChangedEventArgs e) => PaintDetail();
    private void PaintDetail()
    {
        if (Detail == null) return;
        if (Sessions.SelectedItem is not Session row) { Detail.Text = "等待活动连接"; return; }
        var c = row.Data; var chain = c["chains"]?.AsArray().Select(n => (string)n!).ToArray() ?? [];
        var hops = c["group_hops"]?.AsArray().Select(h => Alias((string?)h?["group"], "Group")) ?? Enumerable.Empty<string>();
        var route = string.Join(" → ", hops.Concat(chain.Select(n => Alias(n, "Node"))));
        var exit = chain.LastOrDefault(k => sample?["nodes"]?[k] != null);
        Detail.Text = $"#{row.Id}  {Host(c)}\n{c["rule_kind"]} · #{Number(c["rule_index"])}\n{route}\n出口节点最近观测 · {EndpointObservation(exit == null ? null : sample?["nodes"]?[exit])}\n进程 · 内核未提供";
    }
}
