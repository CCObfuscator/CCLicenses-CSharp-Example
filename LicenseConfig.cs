/// <summary>
/// Values of YOUR application: console > Applications > Integration.
///
/// Keep them compiled into the program. In an editable file (json, ini...) anyone could
/// replace the address and the public key, and point the program to a fake server.
/// None of them is secret. Never add your seller key here.
/// </summary>
internal static class LicenseConfig
{
    public const string ApiUrl = "https://YOUR-LICENSES-HOST/api/v1/";
    public const string AppName = "YOUR_APP_NAME";
    public const string OwnerId = "YOUR_OWNER_ID";
    public const string PublicKey = "YOUR_PUBLIC_KEY"; // 64 hex characters

    /// <summary>Sent when connecting. "Minimum client build" in App settings can reject old versions.</summary>
    public const string Version = "1.0.0";

    /// <summary>
    /// Optional TLS pins: base64 SHA-256 of a public key in the certificate chain. Leave it empty to
    /// use normal certificate checks. If you use it, always add a second backup pin (see README).
    /// </summary>
    public static readonly string[] TlsPins = [];

    /// <summary>How often the license is checked again. Must stay below 120 seconds.</summary>
    public static readonly TimeSpan CheckEvery = TimeSpan.FromSeconds(60);
}
