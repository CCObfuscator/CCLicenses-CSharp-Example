using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Security.Cryptography;

internal static class ProgramFile
{
    /// <summary>
    /// SHA-256 of the file that contains your code: the .exe when it is published as a single
    /// file, or the .dll next to it otherwise.
    /// </summary>
    [UnconditionalSuppressMessage("SingleFile", "IL3000", Justification = "An empty location means single file, which is handled.")]
    public static string Hash()
    {
        var path = Assembly.GetExecutingAssembly().Location;
        using var file = File.OpenRead(path.Length > 0 ? path : Environment.ProcessPath!);
        return Convert.ToHexString(SHA256.HashData(file)).ToLowerInvariant();
    }
}
