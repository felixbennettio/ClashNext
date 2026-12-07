using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace ClashNext.Windows;

public sealed record ProxyOptions(int Flags, string? Server);
public interface IProxyOptions
{
    ProxyOptions Read();
    void Write(ProxyOptions options);
    void Notify();
}

public sealed class ProxyLease : IDisposable
{
    private sealed record Journal(ProxyOptions Before, ProxyOptions Installed);
    private readonly string journal;
    private readonly IProxyOptions settings;
    private readonly FileStream ownership;

    public ProxyLease(string directory, IProxyOptions settings)
    {
        this.settings = settings;
        Directory.CreateDirectory(directory);
        ownership = new(Path.Combine(directory, "owner"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        journal = Path.Combine(directory, "lease.dpapi");
    }
    public void Enable(IPEndPoint listener)
    {
        if (!listener.Address.Equals(IPAddress.Loopback) || listener.Port == 0 || File.Exists(journal))
            throw new InvalidOperationException();
        var state = new Journal(settings.Read(), new(3, listener.ToString())); // DIRECT | PROXY
        var data = ProtectedData.Protect(JsonSerializer.SerializeToUtf8Bytes(state), null, DataProtectionScope.CurrentUser);
        using (var file = new FileStream(journal + ".tmp", FileMode.Create, FileAccess.Write, FileShare.None))
        {
            file.Write(data); file.Flush(true);
        }
        File.Move(journal + ".tmp", journal);
        if (settings.Read() != state.Before)
        {
            File.Delete(journal); // No settings were written by this owner.
            throw new InvalidOperationException();
        }
        settings.Write(state.Installed);
        if (settings.Read() != state.Installed) throw new IOException();
        settings.Notify();
    }
    public void Restore()
    {
        if (!File.Exists(journal)) return;
        var bytes = ProtectedData.Unprotect(File.ReadAllBytes(journal), null, DataProtectionScope.CurrentUser);
        var state = JsonSerializer.Deserialize<Journal>(bytes) ?? throw new InvalidDataException();
        var current = settings.Read();
        if (current != state.Before)
        {
            // Another application or the user may have changed the pair. Preserve that configuration.
            if (current != state.Installed) throw new InvalidOperationException("ownership_conflict");
            settings.Write(state.Before);
            if (settings.Read() != state.Before) throw new IOException();
        }
        settings.Notify();
        File.Delete(journal);
    }
    public void Dispose() => ownership.Dispose();
}
