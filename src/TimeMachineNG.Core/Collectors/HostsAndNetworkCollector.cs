// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Globalization;
using System.Text;
using Microsoft.Win32;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public static class HostsAndNetworkCollector
{
    private static readonly string[] HighValueTargetDomains =
    [
        "microsoft.com", "windowsupdate.com", "google.com", "virustotal.com",
        "kaspersky.com", "bitdefender.com", "banking", "ebanking", "paypal"
    ];

    public static List<HostsAndNetworkRecord> Collect(SnapshotScopeMode scope, StoragePaths paths, LabRegistryArena labArena)
    {
        var results = new List<HostsAndNetworkRecord>();

        if (scope is SnapshotScopeMode.LiveSystem or SnapshotScopeMode.Hybrid)
        {
            string liveHosts = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
            var (proxyEnabled, proxyServer, pacUrl) = ReadLiveInternetSettingsProxy();
            var rec = BuildHostsRecord(liveHosts, isLab: false, proxyEnabled, proxyServer, pacUrl);
            if (rec is not null) results.Add(rec);
        }

        if (scope is SnapshotScopeMode.LabArena or SnapshotScopeMode.Hybrid)
        {
            var (proxyEnabled, proxyServer, pacUrl) = ReadLabInternetSettingsProxy(labArena);
            var rec = BuildHostsRecord(paths.ArenaHostsFile, isLab: true, proxyEnabled, proxyServer, pacUrl);
            if (rec is not null) results.Add(rec);
        }

        return results;
    }

    private static HostsAndNetworkRecord? BuildHostsRecord(
        string hostsPath,
        bool isLab,
        bool proxyEnabled,
        string proxyServer,
        string pacUrl)
    {
        try
        {
            if (!File.Exists(hostsPath)) return null;
            byte[] raw = File.ReadAllBytes(hostsPath);
            string text = Encoding.UTF8.GetString(raw);
            var mappings = ParseHostsMappings(text);

            return new HostsAndNetworkRecord
            {
                HostsFilePath = hostsPath,
                RawBytesBase64 = Convert.ToBase64String(raw),
                Sha256 = StoragePaths.ComputeSha256Hex(raw),
                ParsedMappings = mappings,
                ProxyEnabled = proxyEnabled,
                ProxyServer = proxyServer,
                AutoConfigUrl = pacUrl,
                IsLabArena = isLab
            };
        }
        catch
        {
            return null;
        }
    }

    private static List<HostsMappingEntry> ParseHostsMappings(string content)
    {
        var list = new List<HostsMappingEntry>();
        var lines = content.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i].Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;

            int commentIdx = line.IndexOf('#');
            if (commentIdx >= 0) line = line[..commentIdx].Trim();
            var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            string ip = parts[0];
            for (int j = 1; j < parts.Length; j++)
            {
                string host = parts[j];
                bool suspicious = !host.Equals("localhost", StringComparison.OrdinalIgnoreCase) &&
                                  (ip.StartsWith("127.", StringComparison.Ordinal) || ip == "0.0.0.0" ||
                                   HighValueTargetDomains.Any(d => host.Contains(d, StringComparison.OrdinalIgnoreCase)));
                list.Add(new HostsMappingEntry
                {
                    IpAddress = ip,
                    Hostname = host,
                    LineNumber = i + 1,
                    IsSuspiciousRedirect = suspicious
                });
            }
        }
        return list;
    }

    private static (bool Enabled, string Server, string PacUrl) ReadLiveInternetSettingsProxy()
    {
        try
        {
            using var hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            using var inet = hkcu.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: false);
            if (inet is null) return (false, string.Empty, string.Empty);

            bool enabled = inet.GetValue("ProxyEnable") is { } pe && Convert.ToInt32(pe, CultureInfo.InvariantCulture) == 1;
            string server = inet.GetValue("ProxyServer")?.ToString() ?? string.Empty;
            string pac = inet.GetValue("AutoConfigURL")?.ToString() ?? string.Empty;
            return (enabled, server, pac);
        }
        catch
        {
            return (false, string.Empty, string.Empty);
        }
    }

    private static (bool Enabled, string Server, string PacUrl) ReadLabInternetSettingsProxy(LabRegistryArena labArena)
    {
        var entries = labArena.ReadAllEntries()
            .Where(e => e.HiveAndPath.EndsWith("Internet Settings", StringComparison.OrdinalIgnoreCase))
            .ToList();

        bool enabled = entries.Any(e => e.ValueName == "ProxyEnable" && e.DisplayValue == "1");
        string server = entries.FirstOrDefault(e => e.ValueName == "ProxyServer")?.DisplayValue ?? string.Empty;
        string pac = entries.FirstOrDefault(e => e.ValueName == "AutoConfigURL")?.DisplayValue ?? string.Empty;
        return (enabled, server, pac);
    }
}
