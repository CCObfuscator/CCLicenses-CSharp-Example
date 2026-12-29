using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

/// <summary>
/// CC-HWID: identifies this computer by several independent parts instead of a single value.
///
/// Each part is hashed together with the application name, so serial numbers never leave the
/// computer. The server recognises the computer while most of its parts are the same: a new disk,
/// more memory or a reinstalled Windows do not need a reset. Nothing is stored on the computer, so
/// there is nothing to delete to look like a new one. It does not need administrator rights.
/// </summary>
internal static partial class Hardware
{
    public static string Id(string appName)
    {
        // code => values. The codes and how many values each one keeps are fixed by the server.
        var parts = new SortedDictionary<string, List<string>>();
        void Add(string code, string? value)
        {
            var clean = Regex.Replace((value ?? "").Trim(), @"\s+", " ").ToUpperInvariant();
            if (!IsReal(clean)) return;
            if (!parts.TryGetValue(code, out var values)) parts[code] = values = [];
            values.Add(clean);
        }

        if (OperatingSystem.IsWindows()) ReadWindows(Add);
        else if (OperatingSystem.IsMacOS()) ReadMac(Add);
        else ReadLinux(Add);

        foreach (var card in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (card.NetworkInterfaceType is not (NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211 or NetworkInterfaceType.GigabitEthernet)) continue;
            var address = card.GetPhysicalAddress().ToString();
            if (IsPhysicalAddress(address)) Add("mc", address);
        }

        var id = parts.SelectMany(part => part.Value
            .Select(value => part.Key + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes($"cchwid1\n{appName}\n{part.Key}\n{value}"))).ToLowerInvariant()[..20])
            .Distinct().Order(StringComparer.Ordinal).Take(Limit(part.Key)));
        return "cch1." + string.Join('.', id);
    }

    private static int Limit(string code) => code switch { "rm" => 4, "dk" or "mc" => 3, "gp" => 2, _ => 1 };

    /// <summary>Many boards leave texts such as "Default string": they would be equal on thousands of computers.</summary>
    private static bool IsReal(string value)
    {
        var serial = Regex.Replace(value[(value.LastIndexOf('|') + 1)..], "[^A-Z0-9]", "");
        return serial.Length >= 4 && serial.Distinct().Count() > 1 && !Placeholders().IsMatch(serial);
    }

    [GeneratedRegex("^(TOBEFILLED.*|DEFAULTSTRING|SYSTEMSERIALNUMBER|(BASE|MOTHER)?BOARDSERIAL.*|SERIALNUMBER|NONE|NOTSPECIFIED|NOTAPPLICABLE|NOTAVAILABLE|NOTPROVIDED|UNKNOWN|INVALID|EMPTY|OEM|0?123456789.*|03000200040005000006000700080009)$")]
    private static partial Regex Placeholders();

    /// <summary>Random addresses (second bit of the first byte) and virtual machine or VPN adapters change too often.</summary>
    private static bool IsPhysicalAddress(string mac) =>
        mac.Length == 12 && (Convert.ToByte(mac[..2], 16) & 3) == 0 && mac[..6] is not ("005056" or "000C29" or "000569" or "080027" or "00155D" or "001C42");

    // ---- Windows ------------------------------------------------------------------------------

    [DllImport("kernel32.dll")]
    private static extern uint GetSystemFirmwareTable(uint provider, uint table, byte[]? buffer, uint size);

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void ReadWindows(Action<string, string?> add)
    {
        // The firmware table (SMBIOS), asked to Windows directly. The copy in the registry has the serial numbers removed.
        const uint rsmb = 0x52534D42;
        var table = new byte[GetSystemFirmwareTable(rsmb, 0, null, 0)];
        GetSystemFirmwareTable(rsmb, 0, table, (uint)table.Length);
        ReadSmbios(table, add);

        using var scsi = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DEVICEMAP\Scsi");
        if (scsi is not null) ReadDisks(scsi, add);
        using var displays = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}");
        foreach (var name in displays?.GetSubKeyNames().Where(n => n.All(char.IsDigit)) ?? [])
        {
            using var display = displays!.OpenSubKey(name);
            if (display?.GetValue("MatchingDeviceId") is string device && device.StartsWith("pci", StringComparison.OrdinalIgnoreCase)) add("gp", device);
        }
        using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
        add("os", machine?.GetValue("MachineGuid") as string);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void ReadDisks(RegistryKey key, Action<string, string?> add)
    {
        var isDisk = (key.GetValue("DeviceType") ?? key.GetValue("Type")) as string == "DiskPeripheral";
        var isUsb = (key.GetValue("Identifier") as string ?? "").StartsWith("USB", StringComparison.OrdinalIgnoreCase);
        if (isDisk && !isUsb) add("dk", key.GetValue("SerialNumber") as string);
        foreach (var name in key.GetSubKeyNames())
        {
            using var child = key.OpenSubKey(name);
            if (child is not null) ReadDisks(child, add);
        }
    }

    /// <summary>Goes through the SMBIOS structures: 1 = system, 2 = motherboard, 4 = processor, 17 = memory module.</summary>
    private static void ReadSmbios(byte[] data, Action<string, string?> add)
    {
        for (var start = 8; start + 4 <= data.Length;)
        {
            int type = data[start], length = data[start + 1], end = start + length;
            if (length < 4 || end > data.Length) return;
            var texts = new List<string>();
            var next = end;
            while (next < data.Length && data[next] != 0)
            {
                var stop = Array.IndexOf(data, (byte)0, next);
                if (stop < 0) return;
                texts.Add(Encoding.Latin1.GetString(data, next, stop - next));
                next = stop + 1;
            }
            string Text(int offset) => offset < length && data[start + offset] is > 0 and var index && index <= texts.Count ? texts[index - 1].Trim() : "";

            if (type == 1 && length >= 24) add("sm", Convert.ToHexString(data, start + 8, 16));
            if (type == 2) add("bb", Text(5) + "|" + Text(7));
            if (type == 4 && length >= 17) add("cp", Convert.ToHexString(data, start + 8, 8) + "|" + Text(16));
            if (type == 17) add("rm", Text(0x1A) + "|" + Text(0x18));
            if (type == 127) return;
            start = texts.Count == 0 ? next + 2 : next + 1;
        }
    }

    // ---- Linux and macOS ----------------------------------------------------------------------

    private static void ReadLinux(Action<string, string?> add)
    {
        static string Read(string path) { try { return File.ReadAllText(path).Trim(); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return ""; } }
        static string[] List(string path) { try { return Directory.GetFileSystemEntries(path); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; } }

        // These two can only be read by root; without them the other parts are enough.
        add("sm", Read("/sys/class/dmi/id/product_uuid").Replace("-", ""));
        add("bb", Read("/sys/class/dmi/id/board_name") + "|" + Read("/sys/class/dmi/id/board_serial"));
        foreach (var disk in List("/dev/disk/by-id").Select(Path.GetFileName))
            if (Regex.IsMatch(disk!, "^(nvme|ata|scsi|virtio)-(?!eui|nvme|.*-part[0-9]+$)")) add("dk", disk);
        add("cp", Regex.Match(Read("/proc/cpuinfo"), @"^model name\s*:\s*(.+)$", RegexOptions.Multiline).Groups[1].Value);
        foreach (var device in List("/sys/bus/pci/devices"))
            if (Read(device + "/class").StartsWith("0x03")) add("gp", Read(device + "/vendor") + Read(device + "/device") + Read(device + "/subsystem_device"));
        // In a container, share the file of the host: docker run -v /etc/machine-id:/etc/machine-id:ro
        var machine = Read("/etc/machine-id");
        add("os", machine.Length > 0 ? machine : Environment.MachineName);
    }

    private static void ReadMac(Action<string, string?> add)
    {
        static string Run(string file, string arguments)
        {
            using var process = Process.Start(new ProcessStartInfo(file, arguments) { RedirectStandardOutput = true })!;
            return process.StandardOutput.ReadToEnd();
        }
        var board = Run("/usr/sbin/ioreg", "-rd1 -c IOPlatformExpertDevice");
        add("sm", Regex.Match(board, "\"IOPlatformUUID\" = \"([^\"]+)\"").Groups[1].Value);
        add("bb", Regex.Match(board, "\"IOPlatformSerialNumber\" = \"([^\"]+)\"").Groups[1].Value);
        add("cp", Run("/usr/sbin/sysctl", "-n machdep.cpu.brand_string"));
    }
}
