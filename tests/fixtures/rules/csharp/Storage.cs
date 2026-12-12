// Test cases for src/zazil/rules/csharp/storage.yaml and network.yaml.
using System.Net.Http;
using System.Net.Security;

namespace Zazil.Cases;

public class StorageCases
{
    public async Task Preferences(string token, string password, string theme, IPreferences preferences)
    {
        // ruleid: zazil.csharp.preferences-sensitive-data
        Preferences.Default.Set("auth_token", token);
        // ruleid: zazil.csharp.preferences-sensitive-data
        Preferences.Set("password", password);
        // ruleid: zazil.csharp.preferences-sensitive-data
        preferences.Set("refresh_token", token);
        // ok: zazil.csharp.preferences-sensitive-data
        Preferences.Default.Set("theme", theme);
        // ok: zazil.csharp.preferences-sensitive-data
        Preferences.Default.Set("token_type", "bearer");
        // ok: zazil.csharp.preferences-sensitive-data
        Preferences.Default.Set("has_session", true);
        // ok: zazil.csharp.preferences-sensitive-data
        await SecureStorage.Default.SetAsync("auth_token", token);
        // ruleid: zazil.csharp.clipboard-sensitive-data
        await Clipboard.Default.SetTextAsync(password);
        // ok: zazil.csharp.clipboard-sensitive-data
        await Clipboard.Default.SetTextAsync(theme);
    }

    public HttpClient Network()
    {
        var handler = new HttpClientHandler();
        // ruleid: zazil.csharp.tls-validation-disabled
        handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true;
        // ruleid: zazil.csharp.tls-validation-disabled
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        // ruleid: zazil.csharp.tls-validation-disabled
        ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;
        // ruleid: zazil.csharp.tls-validation-disabled
        var other = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true };
        // ok: zazil.csharp.tls-validation-disabled
        handler.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        // ruleid: zazil.csharp.cleartext-http-url
        var api = "http://api.zazil-demo.net/v1";
        // ok: zazil.csharp.cleartext-http-url
        var local = "http://10.0.2.2:5000";
        // ok: zazil.csharp.cleartext-http-url
        var secure = "https://api.zazil-demo.net/v1";
        // ok: zazil.csharp.cleartext-http-url
        var ns = "http://schemas.microsoft.com/dotnet/2021/maui";
        return new HttpClient(handler) { BaseAddress = new Uri(api + local + secure + ns) };
    }
}
