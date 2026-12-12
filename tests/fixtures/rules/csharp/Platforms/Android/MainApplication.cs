// Test cases for src/zazil/rules/csharp/android-config.yaml.
using Android.App;
using Android.Runtime;

namespace Zazil.Cases;

// ruleid: zazil.csharp.android-debuggable, zazil.csharp.android-cleartext-traffic, zazil.csharp.android-allow-backup
[Application(Debuggable = true, UsesCleartextTraffic = true, AllowBackup = true)]
public class MainApplication : MauiApplication
{
    public MainApplication(IntPtr handle, JniHandleOwnership ownership) : base(handle, ownership) { }
}

// ok: zazil.csharp.android-debuggable, zazil.csharp.android-cleartext-traffic, zazil.csharp.android-allow-backup
[Application(Debuggable = false, AllowBackup = false)]
public class OtherApplication : MauiApplication
{
    public OtherApplication(IntPtr handle, JniHandleOwnership ownership) : base(handle, ownership) { }
}
