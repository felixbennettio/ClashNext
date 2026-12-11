using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using global::Windows.Graphics.Imaging;
using global::Windows.Storage.Streams;

namespace ClashNext.Instrument;

public sealed partial class MainWindow
{
    private async Task CaptureSmoke()
    {
        var args = Environment.GetCommandLineArgs();
        try
        {
            var (theme, commit, output) = (args[3], args[4], args[5]);
            if (!Regex.IsMatch(commit, "^[0-9a-f]{40}$")) throw new ArgumentException();
            Surface.RequestedTheme = tray.Root.RequestedTheme = theme switch
            {
                "light" => ElementTheme.Light, "dark" => ElementTheme.Dark, _ => throw new ArgumentException()
            };
            await PickProfile(args[2]); await StartVerified(true);
            if (!WinRT.Interop.WindowNative.GetWindowHandle(this).Equals(IntPtr.Zero) && sample != null)
            {
                Target.Text = "localhost";
                Route.Text = ClashNext.Windows.Presentation.Trace(await runtime.Trace(Target.Text));
                if (!Route.Text.Contains("direct") || !Status.Text.Contains("监听中")) throw new InvalidDataException();
                await SampleLoopbackTraffic();
                await Capture(Surface, "console", theme, commit, output);
                tray.ShowAtTray();
                await Capture(tray.Root, "flyout", theme, commit, output);
                tray.AppWindow.Hide();
                AppWindow.Resize(new global::Windows.Graphics.SizeInt32(500, 720));
                for (int i = 0; i < 30 && Grid.GetRow(ExitCard) != 3; i++) await Task.Delay(100);
                if (Grid.GetRow(ExitCard) != 3) throw new InvalidDataException("Compact dashboard did not reflow");
                await Capture(Surface, "compact", theme, commit, output);
            }
            else throw new InvalidOperationException();
        }
        catch (Exception error) { Console.Error.WriteLine(error); Environment.ExitCode = 1; }
        finally { runtime.Dispose(); DisposeTrayIcon(); quitting = true; Application.Current.Exit(); }
    }
    // Exercise the actual proxy so the captured chart contains measured transfer rates.
    private async Task SampleLoopbackTraffic()
    {
        using var origin = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        origin.Start();
        using var deadline = new System.Threading.CancellationTokenSource(TimeSpan.FromSeconds(25));
        var token = deadline.Token;
        var proxy = System.Net.IPEndPoint.Parse(runtime.Listener!);
        var block = new byte[8192];
        foreach (int blocks in new[] { 2, 12, 8, 20, 5, 16 })
        {
            async Task Serve()
            {
                using var client = await origin.AcceptTcpClientAsync(token);
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream, leaveOpen: true);
                while (await reader.ReadLineAsync(token) is { Length: > 0 }) { }
                await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {block.Length * blocks}\r\nConnection: close\r\n\r\n"), token);
                for (int i = 0; i < blocks; i++) await stream.WriteAsync(block, token);
            }
            var serve = Serve();
            using var client = new System.Net.Sockets.TcpClient();
            await client.ConnectAsync(proxy.Address, proxy.Port, token);
            using var stream = client.GetStream();
            await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes($"GET http://{origin.LocalEndpoint}/ HTTP/1.1\r\nHost: {origin.LocalEndpoint}\r\nConnection: close\r\n\r\n"), token);
            await stream.CopyToAsync(Stream.Null, token);
            await serve;
            await Task.Delay(1100, token);
            await Refresh();
        }
    }

    private static async Task Capture(FrameworkElement element, string view, string theme, string commit, string directory)
    {
        for (int i = 0; i < 40 && (!element.IsLoaded || element.ActualWidth < 1); i++) await Task.Delay(100);
        element.UpdateLayout();
        var bitmap = new RenderTargetBitmap(); await bitmap.RenderAsync(element);
        var pixels = (await bitmap.GetPixelsAsync()).ToArray();
        if (bitmap.PixelWidth < 200 || bitmap.PixelHeight < 100 || pixels.Distinct().Take(16).Count() < 16)
            throw new InvalidDataException("Empty capture");
        string name = $"{view}-{theme}-{bitmap.PixelWidth}x{bitmap.PixelHeight}-{commit}";
        Directory.CreateDirectory(directory);
        using var memory = new InMemoryRandomAccessStream();
        var encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, memory);
        encoder.SetPixelData(BitmapPixelFormat.Bgra8, BitmapAlphaMode.Premultiplied, (uint)bitmap.PixelWidth,
            (uint)bitmap.PixelHeight, 96, 96, pixels);
        await encoder.FlushAsync(); memory.Seek(0);
        using var file = File.Create(Path.Combine(directory, name + ".png"));
        using var read = memory.AsStreamForRead(); await read.CopyToAsync(file);
        await File.WriteAllTextAsync(Path.Combine(directory, name + ".json"), JsonSerializer.Serialize(new
        { view, theme, commit, width = bitmap.PixelWidth, height = bitmap.PixelHeight, source = "WinUI RenderTargetBitmap", origin = "live_runtime" }));
    }
}
