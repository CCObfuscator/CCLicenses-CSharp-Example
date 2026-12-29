using System.Text.Json.Nodes;

/// <summary>
/// Signs in and keeps checking while the program runs, so a ban, a pause or the end of the
/// license takes effect in about a minute and not at the next start.
/// </summary>
public sealed class LicenseGuard(CCLicensesClient client, string key, string hwid, string version, string programHash) : IDisposable
{
    private const int AllowedNetworkFailures = 5;
    private readonly CancellationTokenSource _stop = new();

    /// <summary>Called once, from a background thread, when the program must stop working.</summary>
    public event Action<string>? Lost;

    public DateTimeOffset ExpiresAt { get; private set; }

    /// <summary>Throws if the license is not valid or the server cannot be reached. Do not start without it.</summary>
    public async Task StartAsync(TimeSpan checkEvery)
    {
        await SignInAsync();
        _ = Task.Run(() => WatchAsync(checkEvery));
    }

    private async Task SignInAsync()
    {
        await client.HelloAsync(version, programHash);
        ReadExpiry(await client.LicenseAsync(key, hwid));
        await client.RegisterDeviceAsync();
    }

    private async Task WatchAsync(TimeSpan checkEvery)
    {
        var failures = 0;
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(checkEvery, _stop.Token);
                try { ReadExpiry(await client.CheckAsync()); }
                // The session may just have ended. A new sign-in tells whether the license is still good.
                catch (Exception error) when (error is not UntrustedServerException) { await SignInAsync(); }
                failures = 0;
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested) { return; }
            catch (Exception error) when (error is HttpRequestException or TaskCanceledException && ++failures < AllowedNetworkFailures) { }
            catch (Exception error) { Lost?.Invoke(error.Message); return; }
        }
    }

    private void ReadExpiry(JsonObject data) =>
        ExpiresAt = data["info"]!["subscriptions"]!.AsArray().Max(s => DateTimeOffset.FromUnixTimeSeconds(long.Parse(s!["expiry"]!.ToString())));

    public void Dispose() => _stop.Cancel();
}
