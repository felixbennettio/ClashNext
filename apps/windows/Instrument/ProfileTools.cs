using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using static ClashNext.Windows.Presentation;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private static string Format(string path) => Path.GetExtension(path).ToLowerInvariant() switch
    {
        ".conf" => "surge", ".json" => "singbox", ".yaml" or ".yml" => "clash", _ => throw new InvalidDataException()
    };

    // Only structured counters and known diagnostic fields reach the UI.
    private static async Task<JsonObject> Tool(params string[] arguments)
    {
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in arguments) start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new IOException();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var errors = child.StandardError.BaseStream.CopyToAsync(Stream.Null, timeout.Token);
        try
        {
            using var output = new MemoryStream(); var buffer = new byte[8192]; int count;
            while ((count = await child.StandardOutput.BaseStream.ReadAsync(buffer, timeout.Token)) > 0)
            {
                if (output.Length + count > 8 * 1024 * 1024) throw new InvalidDataException();
                output.Write(buffer, 0, count);
            }
            await child.WaitForExitAsync(timeout.Token); await errors;
            if (child.ExitCode != 0) throw new InvalidDataException();
            output.Position = 0; return JsonNode.Parse(output)!.AsObject();
        }
        finally { if (!child.HasExited) child.Kill(true); }
    }

    private async Task Preview(string path)
    {
        using var stable = File.OpenRead(path);
        if (stable.Length is < 1 or > 8388608) throw new InvalidDataException();
        var check = await Tool("profile", "inspect", "--profile", path, "--format", Format(path));
        if ((string?)check["status"] != "ok") throw new InvalidDataException();
        var counts = check["counts"];
        string summary = $"{Format(path)} · {Number(counts?["nodes"])} 个节点 · {Number(counts?["groups"])} 个组 · {Number(counts?["rules"])} 条规则";
        if (profilePath != null)
        {
            var diff = await Tool("profile", "diff", "--old", profilePath, "--new", path, "--old-format", Format(profilePath), "--new-format", Format(path), "--json");
            if ((string?)diff["status"] != "ok") throw new InvalidDataException();
            summary += $"\n节点 +{diff["nodes"]!["added"]!.AsArray().Count} / −{diff["nodes"]!["removed"]!.AsArray().Count} · 规则 {Number(diff["rules"]?["old_count"])} → {Number(diff["rules"]?["new_count"])}";
        }
        var dialog = new ContentDialog { XamlRoot = Surface.XamlRoot, RequestedTheme = Surface.ActualTheme, Title = "配置导入预览", Content = summary,
            PrimaryButtonText = "使用此配置", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Close };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary) return;
        ClearSubscription(); await PickProfile(path); ConfigSummary.Text = summary; DoctorResult.Text = "等待检查";
    }

    private async void InstallRules(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        var key = SigningKey.Text.Trim();
        if (!System.Text.RegularExpressions.Regex.IsMatch(key, "^[a-fA-F0-9]{64}$")) { Notice.Text = "请输入 64 位十六进制公钥。"; return; }
        var picker = new global::Windows.Storage.Pickers.FileOpenPicker();
        WinRT.Interop.InitializeWithWindow.Initialize(picker, WinRT.Interop.WindowNative.GetWindowHandle(this));
        picker.FileTypeFilter.Add(".json");
        var manifest = await picker.PickSingleFileAsync(); if (manifest == null) return;
        var store = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "Rules", reviewedHash!, key.ToUpperInvariant());
        var report = await Tool("rules", "update", "--manifest", manifest.Path, "--public-key", key, "--state-dir", store);
        if (report["rule_count"] == null || report["length"] == null) throw new InvalidDataException();
        ruleStore = store;
        RuleReceipt.Text = $"签名已验证 · {Number(report["rule_count"])} 条规则 · CNRB {Number(report["length"])} B · 下次启动生效";
    });

    private async void CheckProfile(object sender, RoutedEventArgs e) => await Action(async () =>
    {
        DoctorResult.Text = "正在检查…";
        try
        {
            var report = await Tool("doctor", "--profile", profilePath!, "--format", Format(profilePath!));
            var checks = report["checks"];
            if ((string?)checks?["integrity"]?["profile"] != "parsed") throw new InvalidDataException();
            DoctorResult.Text = $"配置解析通过 · DNS {checks?["dns"]?["status"]} · {Number(checks?["tls_clock"]?["trusted_roots"])} 个 TLS 信任根";
        }
        catch { DoctorResult.Text = "检查失败"; throw; }
    });
}
