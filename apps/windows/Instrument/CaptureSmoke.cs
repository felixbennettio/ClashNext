using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;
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
                if (!Route.Text.Contains("direct") || !Status.Text.Contains("Listening")) throw new InvalidDataException();
                await Capture(Surface, "console", theme, commit, output);
                tray.ShowAtTray();
                await Capture(tray.Root, "flyout", theme, commit, output);
            }
            else throw new InvalidOperationException();
        }
        catch (Exception error) { Console.Error.WriteLine(error.GetType().Name); Environment.ExitCode = 1; }
        finally { runtime.Dispose(); icon.Dispose(); quitting = true; Application.Current.Exit(); }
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
