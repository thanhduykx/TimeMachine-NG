// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Globalization;
using Microsoft.Win32;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public static class ServicesCollector
{
    public static List<ServiceRecord> Collect(SnapshotScopeMode scope, StoragePaths paths, LabRegistryArena labArena)
    {
        var services = new List<ServiceRecord>();

        if (scope is SnapshotScopeMode.LiveSystem or SnapshotScopeMode.Hybrid)
        {
            CollectLiveServices(services);
        }

        if (scope is SnapshotScopeMode.LabArena or SnapshotScopeMode.Hybrid)
        {
            CollectLabServices(paths, labArena, services);
        }

        return services;
    }

    private static void CollectLiveServices(List<ServiceRecord> services)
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

                    // 0x10 = WIN32_OWN_PROCESS, 0x20 = WIN32_SHARE_PROCESS
                    if ((typeVal & 0x30) == 0) continue;

                    int startVal = sub.GetValue("Start") is { } s ? Convert.ToInt32(s, CultureInfo.InvariantCulture) : 3;
                    bool delayed = sub.GetValue("DelayedAutostart") is { } d && Convert.ToInt32(d, CultureInfo.InvariantCulture) == 1;
                    string displayName = sub.GetValue("DisplayName")?.ToString() ?? svcName;
                    string imagePath = sub.GetValue("ImagePath")?.ToString() ?? string.Empty;
                    string objectName = sub.GetValue("ObjectName")?.ToString() ?? string.Empty;

                    string serviceDll = string.Empty;
                    try
                    {
                        using var paramKey = sub.OpenSubKey("Parameters", writable: false);
                        serviceDll = paramKey?.GetValue("ServiceDll")?.ToString() ?? string.Empty;
                    }
                    catch { }

                    services.Add(new ServiceRecord
                    {
                        ServiceName = svcName,
                        DisplayName = displayName,
                        ServiceType = typeVal,
                        StartType = startVal,
                        DelayedAutostart = delayed,
                        ImagePath = imagePath,
                        ServiceDll = serviceDll,
                        ObjectName = objectName,
                        CurrentState = "RegistryConfigured",
                        IsLabArena = false
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    private static void CollectLabServices(StoragePaths paths, LabRegistryArena labArena, List<ServiceRecord> services)
    {
        var labServices = labArena.ReadDirectSubKeys(@"SYSTEM\CurrentControlSet\Services");
        foreach (var (name, vals) in labServices)
        {
            if (!vals.TryGetValue("Type", out var typeEntry)) continue;
            if (!int.TryParse(typeEntry.Display, out int typeVal) || (typeVal & 0x30) == 0) continue;

            int startVal = vals.TryGetValue("Start", out var st) && int.TryParse(st.Display, out int sv) ? sv : 3;
            string displayName = vals.TryGetValue("DisplayName", out var dn) ? dn.Display : name;
            string imagePath = vals.TryGetValue("ImagePath", out var ip) ? ip.Display : string.Empty;
            string objectName = vals.TryGetValue("ObjectName", out var on) ? on.Display : "LocalSystem";

            services.Add(new ServiceRecord
            {
                ServiceName = name,
                DisplayName = displayName,
                ServiceType = typeVal,
                StartType = startVal,
                ImagePath = imagePath,
                ObjectName = objectName,
                CurrentState = "SimulatedActive",
                IsLabArena = true
            });
        }
    }
}
