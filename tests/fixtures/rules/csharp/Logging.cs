// Test cases for src/zazil/rules/csharp/logging.yaml.
using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace Zazil.Cases;

public class LoggingCases
{
    private readonly ILogger<LoggingCases> _logger;

    public LoggingCases(ILogger<LoggingCases> logger) => _logger = logger;

    public void Login(string userName, string password, string accessToken)
    {
        // ruleid: zazil.csharp.sensitive-data-logged
        Console.WriteLine($"Login ok, token: {accessToken}");
        // ruleid: zazil.csharp.sensitive-data-logged
        _logger.LogInformation("Password is {Password}", password);
        // ruleid: zazil.csharp.sensitive-data-logged
        Android.Util.Log.Debug("auth", "token=" + accessToken);
        // ok: zazil.csharp.sensitive-data-logged
        Console.WriteLine($"Login ok for {userName}");
        // ok: zazil.csharp.sensitive-data-logged
        Debug.WriteLine($"debug only: {accessToken}");
        // ok: zazil.csharp.sensitive-data-logged
        _logger.LogInformation("Password length {Length}", password.Length);
    }
}
