// Test cases for src/zazil/rules/csharp/webview.yaml, code.yaml and auth.yaml.
using Newtonsoft.Json;
using SQLite;

namespace Zazil.Cases;

public class WebViewCases
{
    public void Configure(Android.Webkit.WebView webView, Microsoft.Maui.Controls.WebView mauiWebView, string title)
    {
        // ruleid: zazil.csharp.webview-file-access
        webView.Settings.AllowFileAccessFromFileURLs = true;
        // ruleid: zazil.csharp.webview-file-access
        webView.Settings.AllowUniversalAccessFromFileURLs = true;
        // ok: zazil.csharp.webview-file-access
        webView.Settings.AllowFileAccessFromFileURLs = false;
        // ruleid: zazil.csharp.webview-mixed-content
        webView.Settings.MixedContentMode = MixedContentHandling.AlwaysAllow;
        // ruleid: zazil.csharp.webview-debugging-enabled
        Android.Webkit.WebView.SetWebContentsDebuggingEnabled(true);
        // ruleid: zazil.csharp.webview-javascript-bridge
        webView.AddJavascriptInterface(new JsBridge(), "app");
        // ruleid: zazil.csharp.webview-load-html-interpolated
        mauiWebView.Source = new HtmlWebViewSource { Html = $"<h1>{title}</h1>" };
        // ok: zazil.csharp.webview-load-html-interpolated
        mauiWebView.Source = new HtmlWebViewSource { Html = "<h1>Static</h1>" };
        // ok: zazil.csharp.webview-load-html-interpolated
        mauiWebView.Source = new HtmlWebViewSource { Html = $"<h1>{WebUtility.HtmlEncode(title)}</h1>" };
    }
}

public class CodeCases
{
    public async Task Queries(SQLiteAsyncConnection db, SqliteConnection conn, string name)
    {
        // ruleid: zazil.csharp.sql-injection
        var a = await db.QueryAsync<Item>($"SELECT * FROM Item WHERE Name = '{name}'");
        // ruleid: zazil.csharp.sql-injection
        await db.ExecuteAsync("DELETE FROM Item WHERE Name = '" + name + "'");
        var cmd = conn.CreateCommand();
        // ruleid: zazil.csharp.sql-injection
        cmd.CommandText = $"SELECT * FROM Item WHERE Name = '{name}'";
        // ok: zazil.csharp.sql-injection
        var b = await db.QueryAsync<Item>("SELECT * FROM Item WHERE Name = ?", name);
        // ok: zazil.csharp.sql-injection
        cmd.CommandText = "SELECT * FROM Item WHERE Name = $name";
    }

    public Message Parse(string json)
    {
        // ruleid: zazil.csharp.unsafe-deserialization
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        // ok: zazil.csharp.unsafe-deserialization
        var safe = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        return JsonConvert.DeserializeObject<Message>(json, settings);
    }

    public async Task<bool> Unlock()
    {
        // ruleid: zazil.csharp.biometric-not-crypto-bound
        var result = await CrossFingerprint.Current.AuthenticateAsync(new AuthenticationRequestConfiguration("Unlock", "Confirm"));
        return result.Authenticated;
    }
}
