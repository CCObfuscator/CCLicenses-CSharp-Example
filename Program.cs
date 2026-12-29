// dotnet run -- --hash   prints the hash to approve in console > App settings > Program hash
if (args.Contains("--hash"))
{
    Console.WriteLine(ProgramFile.Hash());
    return 0;
}

const string keyFile = "license.key";
var key = File.Exists(keyFile) ? File.ReadAllText(keyFile).Trim() : "";
if (key.Length == 0)
{
    Console.Write("License key: ");
    key = Console.ReadLine()?.Trim() ?? "";
}

using var client = new CCLicensesClient(LicenseConfig.ApiUrl, LicenseConfig.AppName, LicenseConfig.OwnerId, LicenseConfig.PublicKey, LicenseConfig.TlsPins);
using var guard = new LicenseGuard(client, key, Hardware.Id(LicenseConfig.AppName), LicenseConfig.Version, ProgramFile.Hash());
guard.Lost += reason =>
{
    Console.Error.WriteLine($"License stopped: {reason}");
    Environment.Exit(1); // in a real program: save the user's work first
};

try
{
    await guard.StartAsync(LicenseConfig.CheckEvery);
}
catch (LicenseException error)
{
    Console.Error.WriteLine($"Access denied: {error.Message}");
    return 1;
}
catch (UntrustedServerException error)
{
    Console.Error.WriteLine($"The license server cannot be trusted: {error.Message}");
    return 1;
}
catch (Exception error) when (error is HttpRequestException or TaskCanceledException)
{
    Console.Error.WriteLine($"Could not reach the license server: {error.Message}");
    return 1;
}

File.WriteAllText(keyFile, key); // remember it only after it worked
Console.WriteLine($"License active until {guard.ExpiresAt.LocalDateTime:g}");

// ---- Your program starts here ----
// Tip: keep something it needs on the server, such as a variable or a file, and ask for it now:
//   var settings = await client.GetVariableAsync("settings");
Console.WriteLine("Running. Press Enter to exit.");
Console.ReadLine();

guard.Dispose();
await client.LogoutAsync();
return 0;
