using System;
using System.IO;
using ClashNext.Windows;
using Microsoft.UI.Xaml;

namespace ClashNext.Instrument;

public partial class App : Application
{
    private MainWindow? main;
    private FileStream? instance;
    public App()
    {
        if (Environment.GetCommandLineArgs() is [_, "--ci-capture", _, _, _, _])
        {
            Console.Error.WriteLine("Initializing WinUI application resources");
            DebugSettings.IsXamlResourceReferenceTracingEnabled = true;
            DebugSettings.XamlResourceReferenceFailed += (_, e) => Console.Error.WriteLine(e.Message);
            UnhandledException += (_, e) => Console.Error.WriteLine($"{e.Message}\n{e.Exception}");
        }
        InitializeComponent();
    }
    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        if (Environment.GetCommandLineArgs() is not [_, "--ci-capture", _, _, _, _])
        {
            Directory.CreateDirectory(GuardClient.StateDirectory);
            try { instance = File.Open(Path.Combine(GuardClient.StateDirectory, "console"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) { Exit(); return; }
        }
        main = new MainWindow(); main.Activate();
    }
}
