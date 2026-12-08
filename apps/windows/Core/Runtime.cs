using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public sealed class Runtime : IDisposable
{
    private Process? process;
    private HttpClient? controller;
    private KillOnCloseJob? job;
    public int Pid => process is { HasExited: false } ? process.Id : throw new InvalidOperationException();
    public bool Running => process is { HasExited: false } && controller != null;
    public string? Listener { get; private set; }

    public async Task Start(string profile, bool sandbox = false, int port = 0, string? ruleStore = null)
    {
        if (process != null) throw new InvalidOperationException();
        string format = Path.GetExtension(profile).ToLowerInvariant() switch
        {
            ".yaml" or ".yml" => "clash", ".conf" => "surge", ".json" => "singbox",
            _ => throw new ArgumentException()
        };
        string token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "cn.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        foreach (string arg in new[] { "proxy", "serve", "--profile", Path.GetFullPath(profile), "--format", format,
            "--listen", $"127.0.0.1:{port}", "--http-controller", "127.0.0.1:0", "--controller-secret", token })
            start.ArgumentList.Add(arg);
        if (ruleStore != null) { start.ArgumentList.Add("--rule-state-dir"); start.ArgumentList.Add(ruleStore); }
        if (sandbox) start.ArgumentList.Add("--sandbox-loopback");
        try
        {
            job = new();
            process = Process.Start(start) ?? throw new IOException();
            job.Attach(process);
            process.BeginErrorReadLine(); // Drain diagnostics without displaying profile-derived text.
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            var ready = JsonNode.Parse(await process.StandardOutput.ReadLineAsync(deadline.Token) ?? "")!;
            _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            Listener = Endpoint(ready["listening"]);
            controller = new HttpClient(new HttpClientHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://{Endpoint(ready["http_controller"])}/"),
                Timeout = TimeSpan.FromSeconds(4), MaxResponseContentBufferSize = 16 * 1024 * 1024
            };
            controller.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
            await Snapshot();
        }
        catch { Dispose(); throw; }
    }

    private static string Endpoint(JsonNode? value)
    {
        if (!IPEndPoint.TryParse(value?.GetValue<string>(), out var ep) ||
            !ep.Address.Equals(IPAddress.Loopback) || ep.Port == 0) throw new InvalidDataException();
        return ep.ToString();
    }

    private async Task<JsonObject> Live(string resource)
    {
        if (!Running) throw new InvalidOperationException();
        var result = JsonNode.Parse(await controller!.GetStringAsync(resource))!.AsObject();
        if ((int?)result["schema_version"] != 2 || (string?)result["origin"] != "live_runtime" ||
            (string?)result["status"] != "ok") throw new InvalidDataException();
        return result;
    }

    public Task<JsonObject> Snapshot() => Live("v2/snapshot");
    public Task<JsonObject> Trace(string host)
    {
        if (host.Length > 255 || Uri.CheckHostName(host) == UriHostNameType.Unknown) throw new ArgumentException();
        return Live("v2/trace?target=" + Uri.EscapeDataString(host));
    }
    public async Task Probe(string node)
    {
        if (!Running) throw new InvalidOperationException();
        using var result = await controller!.GetAsync("proxies/" + Uri.EscapeDataString(node) + "/delay?timeout=2500");
        result.EnsureSuccessStatusCode();
    }
    public Task Mode(string mode) => Set(HttpMethod.Patch, "configs", new { mode });
    public Task Select(string group, string member) => Set(HttpMethod.Put, "proxies/" + Uri.EscapeDataString(group), new { name = member });
    private async Task Set(HttpMethod method, string path, object value)
    {
        if (!Running) throw new InvalidOperationException();
        // The cn controller requires Content-Length and rejects chunked requests.
        using var request = new HttpRequestMessage(method, path)
        {
            Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json")
        };
        using var response = await controller!.SendAsync(request);
        response.EnsureSuccessStatusCode();
    }
    public void Dispose()
    {
        controller?.Dispose(); controller = null;
        // Keep the job handle alive through normal shutdown. Closing it also
        // terminates its members if the UI process is killed unexpectedly.
        if (process != null)
        {
            try { if (!process.HasExited) process.Kill(true); }
            catch (InvalidOperationException) when (process.HasExited) { }
            finally { job?.Dispose(); job = null; }
            process.WaitForExit(4000); process.Dispose(); process = null;
        }
        job?.Dispose(); job = null;
        Listener = null;
    }
}
