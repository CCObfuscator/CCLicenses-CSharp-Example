using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

/// <summary>The server answered, and the answer is no: wrong key, expired, banned, other computer...</summary>
public sealed class LicenseException(string message) : Exception(message);

/// <summary>The answer cannot be trusted. Treat it as an attack, never as a network problem.</summary>
public sealed class UntrustedServerException(string message) : Exception(message);

/// <summary>
/// Client for the CCLicenses API v1. Each session creates its own Ed25519 key pair and signs
/// every request; every answer must be signed with the key of your application.
/// </summary>
public sealed class CCLicensesClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _oneAtATime = new(1, 1); // each request uses the nonce of the previous answer
    private readonly string _apiUrl, _appName, _ownerId;
    private readonly Ed25519PublicKeyParameters _serverKey;
    private Ed25519PrivateKeyParameters _sessionKey = null!;
    private string _sessionPublicKey = "", _sessionId = "", _nonce = "";
    private long _counter;
    private volatile bool _pinMismatch;

    public CCLicensesClient(string apiUrl, string appName, string ownerId, string publicKeyHex, IReadOnlyCollection<string>? tlsPins = null)
    {
        var uri = new Uri(apiUrl);
        if (uri.Scheme != Uri.UriSchemeHttps && !uri.IsLoopback) throw new ArgumentException("The API address must use https.");
        if (publicKeyHex.Length != 64) throw new ArgumentException("Set the 64-character public key of your application.");
        (_apiUrl, _appName, _ownerId) = (apiUrl, appName, ownerId);
        _serverKey = new Ed25519PublicKeyParameters(Convert.FromHexString(publicKeyHex));

        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        if (tlsPins is { Count: > 0 })
        {
            handler.ServerCertificateCustomValidationCallback = (_, _, chain, errors) =>
            {
                if (errors != SslPolicyErrors.None || chain is null) return false;
                _pinMismatch = !chain.ChainElements.Any(e => tlsPins.Contains(PinOf(e.Certificate)));
                return !_pinMismatch;
            };
        }
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("CCLicenses-CSharp", "1.0"));
    }

    /// <summary>Opens a session. It does not grant access by itself: sign in afterwards.</summary>
    public async Task HelloAsync(string version, string programHash = "")
    {
        await _oneAtATime.WaitAsync();
        try
        {
            _sessionKey = new Ed25519PrivateKeyParameters(new SecureRandom());
            _sessionPublicKey = Hex(_sessionKey.GeneratePublicKey().GetEncoded());
            _counter = 0;
            var data = await PostAsync(new() { ["type"] = "hello", ["cver"] = version, ["chash"] = programHash });
            _sessionId = Text(data, "sid");
        }
        finally { _oneAtATime.Release(); }
    }

    /// <summary>Signs in with a license key. The first time, the key is activated for this computer.</summary>
    public Task<JsonObject> LicenseAsync(string key, string hwid, string twoFactorCode = "") =>
        CallAsync("license", new() { ["key"] = key, ["hwid"] = hwid, ["code"] = twoFactorCode });

    /// <summary>Creates a user with a password, using a key nobody has used.</summary>
    public Task<JsonObject> RegisterAsync(string username, string password, string key, string hwid) =>
        CallAsync("register", new() { ["username"] = username, ["pass"] = password, ["key"] = key, ["hwid"] = hwid });

    public Task<JsonObject> LoginAsync(string username, string password, string hwid, string twoFactorCode = "") =>
        CallAsync("login", new() { ["username"] = username, ["pass"] = password, ["hwid"] = hwid, ["code"] = twoFactorCode });

    /// <summary>Asks again if the license is still valid.</summary>
    public Task<JsonObject> CheckAsync() => CallAsync("check");

    /// <summary>Counts this computer against "Devices per user".</summary>
    public Task<JsonObject> RegisterDeviceAsync() => CallAsync("device");

    /// <summary>Reads a value you created in console > Variables.</summary>
    public async Task<string> GetVariableAsync(string id) => Text(await CallAsync("var", new() { ["varid"] = id }), "message");

    /// <summary>Downloads a file you added in console > Files. The link works once.</summary>
    public async Task<byte[]> DownloadFileAsync(string fileId) =>
        await _http.GetByteArrayAsync(Text(await CallAsync("file", new() { ["fileid"] = fileId }), "url"));

    public Task<JsonObject> LogAsync(string message) => CallAsync("log", new() { ["message"] = message });

    public Task<JsonObject> LogoutAsync() => CallAsync("logout");

    private async Task<JsonObject> CallAsync(string type, Dictionary<string, string>? fields = null)
    {
        await _oneAtATime.WaitAsync();
        try { return await PostAsync(SignedRequest(type, fields ?? [])); }
        finally { _oneAtATime.Release(); }
    }

    private Dictionary<string, string> SignedRequest(string type, Dictionary<string, string> fields)
    {
        if (_sessionId.Length == 0) throw new InvalidOperationException("Call HelloAsync first.");
        var body = string.Join('&', fields.Select(f => Uri.EscapeDataString(f.Key) + "=" + Uri.EscapeDataString(f.Value)));
        var counter = (++_counter).ToString();
        // These six lines, in this order, are what the server verifies.
        var message = string.Join('\n', "CCL1", type, _sessionId, counter, _nonce, Hex(SHA256.HashData(Encoding.UTF8.GetBytes(body))));
        return new() { ["type"] = type, ["sid"] = _sessionId, ["ctr"] = counter, ["n"] = _nonce, ["sig"] = Sign(message), ["p"] = body };
    }

    private async Task<JsonObject> PostAsync(Dictionary<string, string> form)
    {
        form["app"] = _appName;
        form["ownerid"] = _ownerId;
        form["cpub"] = _sessionPublicKey;
        using var response = await SendAsync(form);
        var raw = await response.Content.ReadAsByteArrayAsync();
        // An unsigned 5xx comes from a proxy or a server that is down: a connection problem, not an answer.
        if ((int)response.StatusCode >= 500 && !response.Headers.Contains("x-signature-ed25519")) throw new HttpRequestException($"The license server is not available ({(int)response.StatusCode}).");
        if (Encoding.UTF8.GetString(raw) == "CC_INVALID_APP") throw new LicenseException("Application not found. Check AppName and OwnerId.");

        // Verify the exact bytes received, before reading anything from them.
        VerifySignature(response.Headers, raw);
        var data = JsonNode.Parse(raw)!.AsObject();
        if (Text(data, "ownerid") != _ownerId) throw new UntrustedServerException("The answer belongs to another application.");
        if (Text(data, "n") is { Length: 32 } next) _nonce = next;
        if (data["success"]?.GetValue<bool>() != true) throw new LicenseException(Text(data, "message"));
        return data;
    }

    private async Task<HttpResponseMessage> SendAsync(Dictionary<string, string> form)
    {
        try { return await _http.PostAsync(_apiUrl, new FormUrlEncodedContent(form)); }
        catch (HttpRequestException) when (_pinMismatch) { throw new UntrustedServerException("The certificate of the server does not match the pinned keys."); }
    }

    private void VerifySignature(HttpResponseHeaders headers, byte[] body)
    {
        var timestamp = headers.TryGetValues("x-signature-timestamp", out var t) ? t.First() : "";
        var signature = headers.TryGetValues("x-signature-ed25519", out var s) ? s.First() : "";
        if (!long.TryParse(timestamp, out var seconds) || signature.Length != 128) throw new UntrustedServerException("The answer is not signed.");
        // An old answer could have been recorded while the license was still valid.
        if (Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - seconds) > 60) throw new UntrustedServerException("The answer is too old. Check the date and time of this computer.");
        var signer = new Ed25519Signer();
        signer.Init(false, _serverKey);
        var stamp = Encoding.ASCII.GetBytes(timestamp);
        signer.BlockUpdate(stamp, 0, stamp.Length);
        signer.BlockUpdate(body, 0, body.Length);
        if (!signer.VerifySignature(Convert.FromHexString(signature))) throw new UntrustedServerException("The signature of the answer is not valid.");
    }

    private string Sign(string message)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, _sessionKey);
        var bytes = Encoding.UTF8.GetBytes(message);
        signer.BlockUpdate(bytes, 0, bytes.Length);
        return Hex(signer.GenerateSignature());
    }

    /// <summary>Same value as: openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64</summary>
    public static string PinOf(X509Certificate2 certificate) =>
        Convert.ToBase64String(SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo()));

    private static string Hex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    private static string Text(JsonObject data, string name) => data[name]?.ToString() ?? "";

    public void Dispose() => _http.Dispose();
}
