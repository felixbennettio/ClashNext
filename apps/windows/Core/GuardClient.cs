using System.Diagnostics;

namespace ClashNext.Windows;

public sealed class GuardClient
{
    public static string StateDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ClashNext", "WinInet");
    public static bool Pending => File.Exists(Path.Combine(StateDirectory, "lease.dpapi"));
    private Process? guard;
    public bool Active => guard is { HasExited: false };

    private static Process Launch(params string[] args)
    {
        var start = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "ProxyGuard.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true
        };
        foreach (string value in args) start.ArgumentList.Add(value);
        return Process.Start(start) ?? throw new IOException();
    }
    public async Task Enable(Runtime runtime)
    {
        if (guard != null || !runtime.Running) throw new InvalidOperationException();
        guard = Launch("enable", runtime.Pid.ToString(), runtime.Listener!);
        try
        {
            await guard.StandardInput.WriteLineAsync("authorized");
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            if (await guard.StandardOutput.ReadLineAsync(deadline.Token) != "enabled") throw new IOException();
        }
        catch { await Restore(); throw; }
    }
    public async Task Restore()
    {
        if (guard == null)
        {
            if (!Pending) return;
            guard = Launch("recover");
        }
        var child = guard;
        child.StandardInput.Close();
        await child.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        guard = null;
        using (child) { if (child.ExitCode != 0) throw new IOException(); }
    }
}
