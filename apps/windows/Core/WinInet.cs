using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ClashNext.Windows;

// Use the default LAN connection of the current user. PAC URLs, bypass lists,
// dial-up entries, WinHTTP and policy are outside the two-option lease.
public sealed class WinInet : IProxyOptions
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Option { public int Kind; public nint Value; }
    [StructLayout(LayoutKind.Sequential)]
    private struct List { public int Size; public nint Connection; public int Count, Error; public nint Options; }
    [DllImport("wininet", SetLastError = true)] static extern bool InternetQueryOptionW(nint h, int key, ref List list, ref int size);
    [DllImport("wininet", SetLastError = true)] static extern bool InternetSetOptionW(nint h, int key, ref List list, int size);
    [DllImport("wininet", SetLastError = true)] static extern bool InternetSetOptionW(nint h, int key, nint data, int size);
    [DllImport("kernel32")] static extern nint GlobalFree(nint memory);
    private static ProxyOptions Access(ProxyOptions? write)
    {
        // Per-machine policy can redirect the LAN options away from this account.
        const string policy = @"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
        if (Registry.GetValue(policy, "ProxySettingsPerUser", 1) is { } policyValue && !Equals(policyValue, 1))
            throw new UnauthorizedAccessException();
        int width = Marshal.SizeOf<Option>();
        nint array = Marshal.AllocHGlobal(2 * width);
        nint text = Marshal.StringToHGlobalUni(write?.Server);
        var list = new List { Size = Marshal.SizeOf<List>(), Count = 2, Options = array };
        try
        {
            // FLAGS_UI returns configured flags including auto-detect (Win7+).
            Marshal.StructureToPtr(new Option { Kind = write == null ? 10 : 1, Value = write?.Flags ?? 0 }, array, false);
            Marshal.StructureToPtr(new Option { Kind = 2, Value = text }, array + width, false);
            if (write != null)
            {
                if (!InternetSetOptionW(0, 75, ref list, list.Size)) throw new Win32Exception();
                return write;
            }
            int size = list.Size;
            if (!InternetQueryOptionW(0, 75, ref list, ref size)) throw new Win32Exception();
            nint result = Marshal.PtrToStructure<Option>(array + width).Value;
            try { return new((int)Marshal.PtrToStructure<Option>(array).Value, Marshal.PtrToStringUni(result)); }
            finally { if (result != 0) GlobalFree(result); }
        }
        finally { Marshal.FreeHGlobal(text); Marshal.FreeHGlobal(array); }
    }
    public ProxyOptions Read() => Access(null);
    public void Write(ProxyOptions value) => Access(value);
    public void Notify()
    {
        if (!InternetSetOptionW(0, 39, 0, 0) || !InternetSetOptionW(0, 37, 0, 0)) throw new Win32Exception();
    }
}
