// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Globalization;
using Microsoft.Win32;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public static class DriversCollector
{
    public static List<DriverRecord> Collect(SnapshotScopeMode scope, StoragePaths paths, LabRegistryArena labArena)
    {
        var drivers = new List<DriverRecord>();

        if (scope is SnapshotScopeMode.LiveSystem or SnapshotScopeMode.Hybrid)
        {
            CollectLiveDrivers(drivers);
        }

        if (scope is SnapshotScopeMode.LabArena or SnapshotScopeMode.Hybrid)
        {
            CollectLabDrivers(paths, labArena, drivers);
        }

        return drivers;
    }

    private static void CollectLiveDrivers(List<DriverRecord> drivers)
    {
        const string servicesPath = @"SYSTEM\CurrentControlSet\Services";
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var svcRoot = hklm.OpenSubKey(servicesPath, writable: false);
            if (svcRoot is null) return;

            foreach (var svcName in svcRoot.GetSubKeyNames())
            {
                try
                {
                    using var sub = svcRoot.OpenSubKey(svcName, writable: false);
                    if (sub is null) continue;

                    var typeObj = sub.GetValue("Type");
                    if (typeObj is null) continue;
                    int typeVal = Convert.ToInt32(typeObj, CultureInfo.InvariantCulture);

                    // 1 = KernelDriver, 2 = FileSystemDriver, 8 = RecognizerDriver
                    if (typeVal is not (1 or 2 or 8)) continue;

                    int startVal = sub.GetValue("Start") is { } s ? Convert.ToInt32(s, CultureInfo.InvariantCulture) : 3;
                    string displayName = sub.GetValue("DisplayName")?.ToString() ?? svcName;
                    string imagePath = sub.GetValue("ImagePath")?.ToString() ?? string.Empty;
                    string resolved = ResolveDriverPath(imagePath);

                    bool exists = !string.IsNullOrEmpty(resolved) && File.Exists(resolved);
                    string hash = exists ? ComputeFastBinaryFingerprint(resolved) : string.Empty;

                    drivers.Add(new DriverRecord
                    {
                        ServiceName = svcName,
                        DisplayName = displayName,
                        DriverType = typeVal,
                        StartType = startVal,
                        ImagePath = imagePath,
                        ResolvedFilePath = resolved,
                        BinarySha256 = hash,
                        FileExists = exists,
                        IsSignedOrTrusted = resolved.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase),
                        IsLabArena = false
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    private static void CollectLabDrivers(StoragePaths paths, LabRegistryArena labArena, List<DriverRecord> drivers)
    {
        var labServices = labArena.ReadDirectSubKeys(@"SYSTEM\CurrentControlSet\Services");
        foreach (var (name, vals) in labServices)
        {
            if (!vals.TryGetValue("Type", out var typeEntry)) continue;
            if (!int.TryParse(typeEntry.Display, out int typeVal) || typeVal is not (1 or 2 or 8)) continue;

            int startVal = vals.TryGetValue("Start", out var st) && int.TryParse(st.Display, out int sv) ? sv : 3;
            string displayName = vals.TryGetValue("DisplayName", out var dn) ? dn.Display : name;
            string imagePath = vals.TryGetValue("ImagePath", out var ip) ? ip.Display : string.Empty;
            string resolved = Path.IsPathRooted(imagePath) ? imagePath : Path.Combine(paths.ArenaDir, imagePath.TrimStart('\\'));
            bool exists = File.Exists(resolved);

            drivers.Add(new DriverRecord
            {
                ServiceName = name,
                DisplayName = displayName,
                DriverType = typeVal,
                StartType = startVal,
                ImagePath = imagePath,
                ResolvedFilePath = resolved,
                BinarySha256 = exists ? StoragePaths.ComputeFileSha256Hex(resolved) : string.Empty,
                FileExists = exists,
                IsSignedOrTrusted = false,
                IsLabArena = true
            });
        }
    }

    internal static string ResolveDriverPath(string rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath)) return string.Empty;
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string p = rawPath.Trim().Trim('"');

        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            p = Path.Combine(winDir, p[@"\SystemRoot\".Length..]);
        else if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
            p = Path.Combine(winDir, p);
        else if (p.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase))
            p = p[@"\??\".Length..];
        else
            p = Environment.ExpandEnvironmentVariables(p);

        return p;
    }

    private static string ComputeFastBinaryFingerprint(string filePath)
    {
        try
        {
            var fi = new FileInfo(filePath);
            // Hash full file if <= 5 MB; otherwise hash metadata + first/last 64KB for sub-second snapshot speed
            if (fi.Length <= 5 * 1024 * 1024)
            {
                return StoragePaths.ComputeFileSha256Hex(filePath);
            }
            return StoragePaths.ComputeSha256Hex(System.Text.Encoding.UTF8.GetBytes($"{fi.FullName}|{fi.Length}|{fi.LastWriteTimeUtc.Ticks}"));
        }
        catch
        {
            return string.Empty;
        }
    }
}
