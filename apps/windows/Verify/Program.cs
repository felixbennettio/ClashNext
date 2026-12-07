using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ClashNext.Windows;

static void Require(bool condition, string operation)
{
    if (!condition) throw new Exception(operation);
}
if (args is ["--disposable-user", var account])
{
    // The CI harness creates a new, randomly named unprivileged user for this run.
    if (!account.StartsWith("CnCi_") || !string.Equals(Environment.UserName, account, StringComparison.OrdinalIgnoreCase)) return 2;
    var store = new WinInet(); var original = store.Read();
    try
    {
        var custom = new ProxyOptions(3, "http=127.0.0.1:12345;https=127.0.0.1:12346"); store.Write(custom);
        using var local = new Runtime();
        await local.Start(Path.Combine(AppContext.BaseDirectory, "local.yaml"), sandbox: true);
        var integration = new GuardClient();
        await integration.Enable(local);
        Require(store.Read() == new ProxyOptions(3, local.Listener), "WinINet enabled");
        await integration.Restore(); Require(store.Read() == custom, "exact WinINet restore");
        await integration.Enable(local);
        local.Dispose();
        for (int attempt = 0; attempt < 100 && integration.Active; attempt++) await Task.Delay(100);
        await integration.Restore(); Require(store.Read() == custom, "runtime exit restore");
    }
    finally { store.Write(original); store.Notify(); }
    return 0;
}
if (args is not [var profile]) return 2;
using var runtime = new Runtime();
await runtime.Start(profile, sandbox: true);
using var child = Process.GetProcessById(runtime.Pid);
var snapshot = await runtime.Snapshot(); Require((string?)snapshot["mode"] == "rule", "rule mode");
await runtime.Mode("direct"); Require((string?)(await runtime.Snapshot())["mode"] == "direct", "mode mutation");
await runtime.Mode("rule"); await runtime.Select("Local", "REJECT");
Require((string?)(await runtime.Trace("localhost"))["final_action"] == "reject", "reject trace");
await runtime.Select("Local", "DIRECT");
Require((string?)(await runtime.Trace("localhost"))["final_action"] == "direct", "direct trace");
using var origin = new TcpListener(IPAddress.Loopback, 0); origin.Start();
using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
var serve = Task.Run(async () =>
{
    using var socket = await origin.AcceptTcpClientAsync(deadline.Token); using var stream = socket.GetStream();
    using var reader = new StreamReader(stream, leaveOpen: true);
    while (await reader.ReadLineAsync(deadline.Token) is { Length: > 0 }) { }
    await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nverified"u8.ToArray(), deadline.Token);
});
using (var proxy = new TcpClient())
{
    var endpoint = IPEndPoint.Parse(runtime.Listener!); await proxy.ConnectAsync(endpoint.Address, endpoint.Port, deadline.Token);
    using var stream = proxy.GetStream(); var address = origin.LocalEndpoint.ToString();
    await stream.WriteAsync(Encoding.ASCII.GetBytes($"GET http://{address}/ HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"), deadline.Token);
    using var reader = new StreamReader(stream); Require((await reader.ReadToEndAsync(deadline.Token)).EndsWith("verified"), "forwarding");
}
await serve;
snapshot = await runtime.Snapshot(); Require((ulong)snapshot["traffic"]!["bytes_downloaded"]! > 0, "real byte counters");
runtime.Dispose(); Require(child.WaitForExit(4000), "supervised stop");
Require(!Presentation.Alias("https://token@host/path", "Group").Contains("token"), "redaction");
string directory = Directory.CreateTempSubdirectory().FullName;
try
{
    foreach (var before in new ProxyOptions[] { new(1, null), new(9, ""), new(5, "http=localhost:8") })
    {
        var store = new MemorySettings(before); var endpoint = new IPEndPoint(IPAddress.Loopback, 32123);
        using (var first = new ProxyLease(directory, store)) first.Enable(endpoint);
        using var recovered = new ProxyLease(directory, store); var installed = store.Value;
        store.Value = new(1, "external-change");
        try { recovered.Restore(); throw new Exception("overwrote external change"); }
        catch (InvalidOperationException) { Require(store.Value.Server == "external-change", "conflict preservation"); }
        store.Value = installed; recovered.Restore(); Require(store.Value == before, "recovery"); recovered.Restore();
    }
}
finally { Directory.Delete(directory, true); }
return 0;

sealed class MemorySettings(ProxyOptions initial) : IProxyOptions
{
    public ProxyOptions Value = initial;
    public ProxyOptions Read() => Value;
    public void Write(ProxyOptions options) => Value = options;
    public void Notify() { }
}
