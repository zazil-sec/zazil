// Test cases for src/zazil/rules/csharp/protections.yaml (not findings: they record protections).
using System.Security.Cryptography.X509Certificates;

namespace Zazil.Cases;

public class ProtectionCases
{
    const string PinnedKey = "3082010A0282010100C3";

    public HttpClient Pinned()
    {
        var handler = new HttpClientHandler
        {
            // ruleid: zazil.csharp.protection.certificate-pinning
            ServerCertificateCustomValidationCallback = (m, cert, chain, errors) => cert?.GetPublicKeyString() == PinnedKey,
        };
        return new HttpClient(handler);
    }

    public void Secure(Android.App.Activity activity, IScreenSecurity screenSecurity)
    {
        // ruleid: zazil.csharp.protection.screenshot-prevention
        activity.Window.SetFlags(WindowManagerFlags.Secure, WindowManagerFlags.Secure);
        // ruleid: zazil.csharp.protection.screenshot-prevention
        screenSecurity.ActivateScreenSecurityProtection();
        // ruleid: zazil.csharp.protection.root-detection
        var rooted = new RootBeer(activity).IsRooted;
    }
}
