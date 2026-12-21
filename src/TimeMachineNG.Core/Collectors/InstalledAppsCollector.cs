// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using Microsoft.Win32;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public static class InstalledAppsCollector
{
    private static readonly (RegistryHive Hive, string RootName, string Path)[] UninstallRoots =
    [
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (RegistryHive.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
    ];

    public static List<InstalledAppRecord> Collect(SnapshotScopeMode scope, StoragePaths paths, LabRegistryArena labArena)
    {
        var apps = new List<InstalledAppRecord>();

        if (scope is SnapshotScopeMode.LiveSystem or SnapshotScopeMode.Hybrid)
        {
            foreach (var root in UninstallRoots)
            {
                CollectUninstallRoot(root.Hive, root.RootName, root.Path, apps);
            }

            CollectStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.Startup), isLab: false, apps);
            CollectStartupFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), isLab: false, apps);
        }

        if (scope is SnapshotScopeMode.LabArena or SnapshotScopeMode.Hybrid)
        {
            var labApps = labArena.ReadDirectSubKeys(@"Software\Microsoft\Windows\CurrentVersion\Uninstall");
            foreach (var (appId, vals) in labApps)
            {
                apps.Add(new InstalledAppRecord
                {
                    RegistryKeyPath = $@"LABHIVE\Software\Microsoft\Windows\CurrentVersion\Uninstall\{appId}",
                    AppId = appId,
                    DisplayName = vals.TryGetValue("DisplayName", out var dn) ? dn.Display : appId,
                    DisplayVersion = vals.TryGetValue("DisplayVersion", out var dv) ? dv.Display : "1.0",
                    Publisher = vals.TryGetValue("Publisher", out var pub) ? pub.Display : string.Empty,
                    InstallLocation = vals.TryGetValue("InstallLocation", out var loc) ? loc.Display : string.Empty,
                    UninstallString = vals.TryGetValue("UninstallString", out var un) ? un.Display : string.Empty,
                    IsLabArena = true
                });
            }

            CollectStartupFolder(paths.ArenaStartupDir, isLab: true, apps);
        }

        return apps;
    }

    private static void CollectUninstallRoot(RegistryHive hive, string rootName, string subKeyPath, List<InstalledAppRecord> apps)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var uninstallKey = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (uninstallKey is null) return;

            foreach (var appId in uninstallKey.GetSubKeyNames())
            {
                try
                {
                    using var appKey = uninstallKey.OpenSubKey(appId, writable: false);
                    if (appKey is null) continue;

                    string? displayName = appKey.GetValue("DisplayName")?.ToString();
                    if (string.IsNullOrWhiteSpace(displayName)) continue;

                    apps.Add(new InstalledAppRecord
                    {
                        RegistryKeyPath = $"{rootName}\\{subKeyPath}\\{appId}",
                        AppId = appId,
                        DisplayName = displayName,
                        DisplayVersion = appKey.GetValue("DisplayVersion")?.ToString() ?? string.Empty,
                        Publisher = appKey.GetValue("Publisher")?.ToString() ?? string.Empty,
                        InstallLocation = appKey.GetValue("InstallLocation")?.ToString() ?? string.Empty,
                        UninstallString = appKey.GetValue("UninstallString")?.ToString() ?? string.Empty,
                        InstallDate = appKey.GetValue("InstallDate")?.ToString() ?? string.Empty,
                        IsLabArena = false
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    private static void CollectStartupFolder(string folder, bool isLab, List<InstalledAppRecord> apps)
    {
        if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder)) return;
        try
        {
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                var name = Path.GetFileName(file);
                if (string.Equals(name, "desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;

                string hash = string.Empty;
                try { hash = StoragePaths.ComputeFileSha256Hex(file); } catch { }

                apps.Add(new InstalledAppRecord
                {
                    RegistryKeyPath = folder,
                    AppId = $"StartupFile::{name}",
                    DisplayName = name,
                    IsStartupItem = true,
                    StartupFilePath = file,
                    StartupFileSha256 = hash,
                    IsLabArena = isLab
                });
            }
        }
        catch { }
    }
}
