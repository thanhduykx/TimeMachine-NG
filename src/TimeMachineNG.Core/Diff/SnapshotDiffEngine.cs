// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Diff;

public enum DiffChangeType
{
    Added,
    Modified,
    Deleted
}

public enum ThreatRiskLevel
{
    Info,
    Medium,
    High,
    Critical
}

public sealed record DiffItem
{
    public required string Category { get; init; }
    public DiffChangeType ChangeType { get; init; }
    public required string KeyOrPath { get; init; }
    public string BeforeSummary { get; init; } = string.Empty;
    public string AfterSummary { get; init; } = string.Empty;
    public ThreatRiskLevel RiskLevel { get; init; }
    public string MitreTechniqueId { get; init; } = string.Empty;
    public string MitreTechniqueName { get; init; } = string.Empty;
    public string ThreatExplanationVi { get; init; } = string.Empty;
    public bool IsLabArena { get; init; }
}

public sealed class SnapshotDiffReport
{
    public required string BaselineLabel { get; init; }
    public required string CurrentLabel { get; init; }
    public DateTime ComparedAtUtc { get; init; } = DateTime.UtcNow;
    public List<DiffItem> Items { get; init; } = new();

    public int AddedCount => Items.Count(i => i.ChangeType == DiffChangeType.Added);
    public int ModifiedCount => Items.Count(i => i.ChangeType == DiffChangeType.Modified);
    public int DeletedCount => Items.Count(i => i.ChangeType == DiffChangeType.Deleted);
    public int TotalChanges => Items.Count;
    public int LabArenaChanges => Items.Count(i => i.IsLabArena);
    public bool IsClean => Items.Count == 0;

    public int ThreatScore
    {
        get
        {
            if (Items.Count == 0) return 0;
            int score = 0;
            foreach (var item in Items)
            {
                score += item.RiskLevel switch
                {
                    ThreatRiskLevel.Critical => 25,
                    ThreatRiskLevel.High => 15,
                    ThreatRiskLevel.Medium => 8,
                    _ => 2
                };
            }
            return Math.Min(100, score);
        }
    }

    public string RiskVerdict => ThreatScore switch
    {
        0 => "SẠCH AN TOÀN (CLEAN — 0 THAY ĐỔI)",
        < 30 => "CẢNH BÁO NHẸ (LOW ANOMALY)",
        < 70 => "NGHI NGỜ XÂM NHẬP (SUSPICIOUS)",
        _ => "NGUY KỊCH — PHÁT HIỆN MALWARE PERSISTENCE! (CRITICAL)"
    };
}

public static class SnapshotDiffEngine
{
    public static SnapshotDiffReport Compare(SystemSnapshotManifest baseline, SystemSnapshotManifest current)
    {
        var items = new List<DiffItem>();

        CompareRegistry(baseline.RegistryEntries, current.RegistryEntries, items);
        CompareDrivers(baseline.Drivers, current.Drivers, items);
        CompareServices(baseline.Services, current.Services, items);
        CompareAppsAndStartup(baseline.InstalledApps, current.InstalledApps, items);
        CompareHosts(baseline.HostsSnapshots, current.HostsSnapshots, items);
        CompareTasks(baseline.ScheduledTasks, current.ScheduledTasks, items);
        CompareTrackedFiles(baseline.TrackedFiles, current.TrackedFiles, items);

        return new SnapshotDiffReport
        {
            BaselineLabel = baseline.Label,
            CurrentLabel = current.Label,
            Items = items.OrderByDescending(i => i.RiskLevel).ThenBy(i => i.Category).ToList()
        };
    }

    private static void CompareRegistry(List<RegistryEntryRecord> before, List<RegistryEntryRecord> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            if (!bMap.TryGetValue(kv.Key, out var oldRec))
            {
                var (risk, mitreId, mitreName, exp) = ClassifyRegistryThreat(kv.Value);
                items.Add(new DiffItem
                {
                    Category = $"Registry ({kv.Value.Category})",
                    ChangeType = DiffChangeType.Added,
                    KeyOrPath = kv.Key,
                    BeforeSummary = "(Không tồn tại)",
                    AfterSummary = kv.Value.DisplayValue,
                    RiskLevel = risk,
                    MitreTechniqueId = mitreId,
                    MitreTechniqueName = mitreName,
                    ThreatExplanationVi = exp,
                    IsLabArena = kv.Value.IsLabArena
                });
            }
            else if (!string.Equals(oldRec.Sha256, kv.Value.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                var (risk, mitreId, mitreName, exp) = ClassifyRegistryThreat(kv.Value);
                items.Add(new DiffItem
                {
                    Category = $"Registry ({kv.Value.Category})",
                    ChangeType = DiffChangeType.Modified,
                    KeyOrPath = kv.Key,
                    BeforeSummary = oldRec.DisplayValue,
                    AfterSummary = kv.Value.DisplayValue,
                    RiskLevel = risk,
                    MitreTechniqueId = mitreId,
                    MitreTechniqueName = mitreName,
                    ThreatExplanationVi = exp,
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }

        foreach (var kv in bMap)
        {
            if (!aMap.ContainsKey(kv.Key))
            {
                items.Add(new DiffItem
                {
                    Category = $"Registry ({kv.Value.Category})",
                    ChangeType = DiffChangeType.Deleted,
                    KeyOrPath = kv.Key,
                    BeforeSummary = kv.Value.DisplayValue,
                    AfterSummary = "(Đã bị xóa)",
                    RiskLevel = ThreatRiskLevel.Medium,
                    MitreTechniqueId = "T1112",
                    MitreTechniqueName = "Modify Registry",
                    ThreatExplanationVi = "Khóa/giá trị Registry bị xóa so với bản snapshot sạch.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }
    }

    private static void CompareDrivers(List<DriverRecord> before, List<DriverRecord> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            if (!bMap.TryGetValue(kv.Key, out var oldRec))
            {
                items.Add(new DiffItem
                {
                    Category = "Kernel Driver (.sys)",
                    ChangeType = DiffChangeType.Added,
                    KeyOrPath = $"{kv.Value.ServiceName} -> {kv.Value.ImagePath}",
                    BeforeSummary = "(Chưa cài)",
                    AfterSummary = $"Start={kv.Value.StartType}, Signed={kv.Value.IsSignedOrTrusted}",
                    RiskLevel = kv.Value.IsSignedOrTrusted ? ThreatRiskLevel.High : ThreatRiskLevel.Critical,
                    MitreTechniqueId = "T1014",
                    MitreTechniqueName = "Rootkit / Kernel Driver Persistence",
                    ThreatExplanationVi = "Phát hiện Kernel Driver mới — có thể là Rootkit chạy mức Ring-0.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
            else if (!string.Equals(oldRec.BinarySha256, kv.Value.BinarySha256, StringComparison.OrdinalIgnoreCase) ||
                     oldRec.StartType != kv.Value.StartType)
            {
                items.Add(new DiffItem
                {
                    Category = "Kernel Driver (.sys)",
                    ChangeType = DiffChangeType.Modified,
                    KeyOrPath = kv.Value.ServiceName,
                    BeforeSummary = $"Start={oldRec.StartType}, SHA256={ShortHash(oldRec.BinarySha256)}",
                    AfterSummary = $"Start={kv.Value.StartType}, SHA256={ShortHash(kv.Value.BinarySha256)}",
                    RiskLevel = ThreatRiskLevel.Critical,
                    MitreTechniqueId = "T1543.003",
                    MitreTechniqueName = "Modify System Driver",
                    ThreatExplanationVi = "File nhị phân hoặc cấu hình khởi động của Kernel Driver đã bị thay đổi.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }

        foreach (var kv in bMap.Where(k => !aMap.ContainsKey(k.Key)))
        {
            items.Add(new DiffItem
            {
                Category = "Kernel Driver (.sys)",
                ChangeType = DiffChangeType.Deleted,
                KeyOrPath = kv.Value.ServiceName,
                BeforeSummary = kv.Value.ImagePath,
                AfterSummary = "(Bị gỡ bỏ)",
                RiskLevel = ThreatRiskLevel.High,
                MitreTechniqueId = "T1562.001",
                MitreTechniqueName = "Impair Defenses",
                ThreatExplanationVi = "Driver hệ thống bị gỡ bỏ so với snapshot gốc.",
                IsLabArena = kv.Value.IsLabArena
            });
        }
    }

    private static void CompareServices(List<ServiceRecord> before, List<ServiceRecord> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            if (!bMap.TryGetValue(kv.Key, out var oldRec))
            {
                items.Add(new DiffItem
                {
                    Category = "Windows Service",
                    ChangeType = DiffChangeType.Added,
                    KeyOrPath = $"{kv.Value.ServiceName} ({kv.Value.ImagePath})",
                    BeforeSummary = "(Không tồn tại)",
                    AfterSummary = $"Start={kv.Value.StartType}, Account={kv.Value.ObjectName}",
                    RiskLevel = ThreatRiskLevel.High,
                    MitreTechniqueId = "T1543.003",
                    MitreTechniqueName = "Create or Modify System Process: Windows Service",
                    ThreatExplanationVi = "Windows Service mới được cài đặt để chạy ngầm bền vững.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
            else if (!string.Equals(oldRec.ImagePath, kv.Value.ImagePath, StringComparison.OrdinalIgnoreCase) ||
                     !string.Equals(oldRec.ServiceDll, kv.Value.ServiceDll, StringComparison.OrdinalIgnoreCase))
            {
                items.Add(new DiffItem
                {
                    Category = "Windows Service",
                    ChangeType = DiffChangeType.Modified,
                    KeyOrPath = kv.Value.ServiceName,
                    BeforeSummary = $"{oldRec.ImagePath} {oldRec.ServiceDll}".Trim(),
                    AfterSummary = $"{kv.Value.ImagePath} {kv.Value.ServiceDll}".Trim(),
                    RiskLevel = ThreatRiskLevel.Critical,
                    MitreTechniqueId = "T1543.003",
                    MitreTechniqueName = "Windows Service Hijack",
                    ThreatExplanationVi = "ImagePath hoặc ServiceDll của dịch vụ Windows bị đánh tráo.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }
    }

    private static void CompareAppsAndStartup(List<InstalledAppRecord> before, List<InstalledAppRecord> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            if (!bMap.TryGetValue(kv.Key, out var oldRec))
            {
                bool isStartup = kv.Value.IsStartupItem;
                items.Add(new DiffItem
                {
                    Category = isStartup ? "Startup Folder" : "Installed App",
                    ChangeType = DiffChangeType.Added,
                    KeyOrPath = isStartup ? kv.Value.StartupFilePath : kv.Value.DisplayName,
                    BeforeSummary = "(Không có)",
                    AfterSummary = isStartup ? $"SHA256={ShortHash(kv.Value.StartupFileSha256)}" : $"{kv.Value.DisplayVersion} ({kv.Value.Publisher})",
                    RiskLevel = isStartup ? ThreatRiskLevel.Critical : ThreatRiskLevel.Medium,
                    MitreTechniqueId = isStartup ? "T1547.001" : "T1072",
                    MitreTechniqueName = isStartup ? "Startup Folder Persistence" : "Software Deployment",
                    ThreatExplanationVi = isStartup ? "File tự khởi động mới được thả vào thư mục Startup." : "Phần mềm mới được cài đặt vào hệ thống.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }
    }

    private static void CompareHosts(List<HostsAndNetworkRecord> before, List<HostsAndNetworkRecord> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            if (bMap.TryGetValue(kv.Key, out var oldRec))
            {
                if (!string.Equals(oldRec.Sha256, kv.Value.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    var addedHosts = kv.Value.ParsedMappings
                        .Where(m => !oldRec.ParsedMappings.Any(om => om.Hostname == m.Hostname && om.IpAddress == m.IpAddress))
                        .Select(m => $"{m.IpAddress} -> {m.Hostname}")
                        .ToList();

                    items.Add(new DiffItem
                    {
                        Category = "Hosts File (DNS)",
                        ChangeType = DiffChangeType.Modified,
                        KeyOrPath = kv.Value.HostsFilePath,
                        BeforeSummary = $"SHA256={ShortHash(oldRec.Sha256)} ({oldRec.ParsedMappings.Count} rules)",
                        AfterSummary = addedHosts.Count > 0 ? string.Join("; ", addedHosts) : $"SHA256={ShortHash(kv.Value.Sha256)}",
                        RiskLevel = ThreatRiskLevel.High,
                        MitreTechniqueId = "T1565.001",
                        MitreTechniqueName = "Stored Data Manipulation: Hosts File Hijack",
                        ThreatExplanationVi = "File hosts bị sửa đổi để chuyển hướng tên miền (chặn Windows Update / Phishing ngân hàng).",
                        IsLabArena = kv.Value.IsLabArena
                    });
                }

                if (oldRec.ProxyEnabled != kv.Value.ProxyEnabled || oldRec.ProxyServer != kv.Value.ProxyServer)
                {
                    items.Add(new DiffItem
                    {
                        Category = "Network Proxy",
                        ChangeType = DiffChangeType.Modified,
                        KeyOrPath = "Internet Settings Proxy",
                        BeforeSummary = $"Enabled={oldRec.ProxyEnabled}, Server={oldRec.ProxyServer}",
                        AfterSummary = $"Enabled={kv.Value.ProxyEnabled}, Server={kv.Value.ProxyServer}",
                        RiskLevel = ThreatRiskLevel.High,
                        MitreTechniqueId = "T1090.001",
                        MitreTechniqueName = "Internal Proxy / MitM Interception",
                        ThreatExplanationVi = "Cấu hình Proxy trình duyệt bị chiếm quyền để nghe lén lưu lượng HTTP/HTTPS.",
                        IsLabArena = kv.Value.IsLabArena
                    });
                }
            }
        }
    }

    private static void CompareTasks(List<ScheduledTaskRecord> before, List<ScheduledTaskRecord> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            if (!bMap.TryGetValue(kv.Key, out var oldRec))
            {
                items.Add(new DiffItem
                {
                    Category = "Scheduled Task",
                    ChangeType = DiffChangeType.Added,
                    KeyOrPath = $"{kv.Value.TaskPath}\\{kv.Value.TaskName}",
                    BeforeSummary = "(Không tồn tại)",
                    AfterSummary = $"{kv.Value.Command} {kv.Value.Arguments}".Trim(),
                    RiskLevel = ThreatRiskLevel.High,
                    MitreTechniqueId = "T1053.005",
                    MitreTechniqueName = "Scheduled Task/Job",
                    ThreatExplanationVi = "Tác vụ lập lịch mới được tạo để tự kích hoạt payload định kỳ hoặc khi đăng nhập.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
            else if (!string.Equals(oldRec.XmlSha256, kv.Value.XmlSha256, StringComparison.OrdinalIgnoreCase))
            {
                items.Add(new DiffItem
                {
                    Category = "Scheduled Task",
                    ChangeType = DiffChangeType.Modified,
                    KeyOrPath = $"{kv.Value.TaskPath}\\{kv.Value.TaskName}",
                    BeforeSummary = oldRec.Command,
                    AfterSummary = kv.Value.Command,
                    RiskLevel = ThreatRiskLevel.High,
                    MitreTechniqueId = "T1053.005",
                    MitreTechniqueName = "Scheduled Task Modified",
                    ThreatExplanationVi = "Định nghĩa XML của Scheduled Task bị chỉnh sửa.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }
    }

    private static void CompareTrackedFiles(List<TrackedFileBlob> before, List<TrackedFileBlob> after, List<DiffItem> items)
    {
        var bMap = before.ToDictionary(x => x.LogicalPath, StringComparer.OrdinalIgnoreCase);
        var aMap = after.ToDictionary(x => x.LogicalPath, StringComparer.OrdinalIgnoreCase);

        foreach (var kv in aMap)
        {
            // Skip hosts since already reported in CompareHosts
            if (kv.Key.EndsWith("hosts", StringComparison.OrdinalIgnoreCase)) continue;

            if (!bMap.TryGetValue(kv.Key, out var oldRec))
            {
                bool isRansom = kv.Key.EndsWith(".locked_demo", StringComparison.OrdinalIgnoreCase) ||
                                kv.Key.Contains("README", StringComparison.OrdinalIgnoreCase);
                items.Add(new DiffItem
                {
                    Category = isRansom ? "Ransomware Artifact" : "Arena File",
                    ChangeType = DiffChangeType.Added,
                    KeyOrPath = kv.Key,
                    BeforeSummary = "(Không tồn tại)",
                    AfterSummary = $"{kv.Value.SizeBytes} bytes (SHA256={ShortHash(kv.Value.Sha256)})",
                    RiskLevel = isRansom ? ThreatRiskLevel.Critical : ThreatRiskLevel.High,
                    MitreTechniqueId = isRansom ? "T1486" : "T1105",
                    MitreTechniqueName = isRansom ? "Data Encrypted for Impact (Ransomware)" : "Ingress Tool Transfer",
                    ThreatExplanationVi = isRansom ? "Phát hiện file bị mã hóa (.locked_demo) hoặc thư đòi tiền chuộc Ransomware!" : "File lạ mới được thả vào hệ thống.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
            else if (!string.Equals(oldRec.Sha256, kv.Value.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                items.Add(new DiffItem
                {
                    Category = "Tracked File",
                    ChangeType = DiffChangeType.Modified,
                    KeyOrPath = kv.Key,
                    BeforeSummary = $"SHA256={ShortHash(oldRec.Sha256)}",
                    AfterSummary = $"SHA256={ShortHash(kv.Value.Sha256)}",
                    RiskLevel = ThreatRiskLevel.High,
                    MitreTechniqueId = "T1565.001",
                    MitreTechniqueName = "Stored Data Manipulation",
                    ThreatExplanationVi = "Nội dung file được bảo vệ đã bị sửa đổi.",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }

        foreach (var kv in bMap)
        {
            if (kv.Key.EndsWith("hosts", StringComparison.OrdinalIgnoreCase)) continue;
            if (!aMap.ContainsKey(kv.Key))
            {
                items.Add(new DiffItem
                {
                    Category = "Protected Document",
                    ChangeType = DiffChangeType.Deleted,
                    KeyOrPath = kv.Key,
                    BeforeSummary = $"{kv.Value.SizeBytes} bytes (SHA256={ShortHash(kv.Value.Sha256)})",
                    AfterSummary = "(BỊ XÓA / MÃ HÓA MẤT FILE GỐC)",
                    RiskLevel = ThreatRiskLevel.Critical,
                    MitreTechniqueId = "T1486",
                    MitreTechniqueName = "Data Destruction / Ransomware Encryption",
                    ThreatExplanationVi = "Tài liệu gốc đã bị xóa hoặc bị mã hóa thay thế!",
                    IsLabArena = kv.Value.IsLabArena
                });
            }
        }
    }

    private static (ThreatRiskLevel Risk, string MitreId, string MitreName, string Explanation) ClassifyRegistryThreat(RegistryEntryRecord rec)
    {
        string path = rec.HiveAndPath;
        string val = rec.DisplayValue;

        if (rec.Category.Equals("UacBypass", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("ms-settings", StringComparison.OrdinalIgnoreCase))
        {
            return (ThreatRiskLevel.Critical, "T1548.002", "Bypass User Account Control (ms-settings)",
                "Kỹ thuật UAC Bypass kinh điển (fodhelper/computerdefaults) để leo thang đặc quyền.");
        }

        if (rec.Category.Equals("IFEO", StringComparison.OrdinalIgnoreCase) ||
            path.Contains("Image File Execution Options", StringComparison.OrdinalIgnoreCase))
        {
            return (ThreatRiskLevel.Critical, "T1546.012", "Image File Execution Options Injection",
                "Cài Debugger hijack vào tiến trình hệ thống (ví dụ taskmgr.exe) để chặn người dùng mở Task Manager.");
        }

        if (rec.Category.Equals("Winlogon", StringComparison.OrdinalIgnoreCase))
        {
            return (ThreatRiskLevel.Critical, "T1547.004", "Winlogon Helper DLL / Shell Hijack",
                "Chỉnh sửa Winlogon Userinit/Shell để thực thi mã độc mỗi khi đăng nhập Windows.");
        }

        if (rec.Category is "Run" or "RunOnce")
        {
            bool suspiciousVal = val.Contains("AppData", StringComparison.OrdinalIgnoreCase) ||
                                 val.Contains("Temp", StringComparison.OrdinalIgnoreCase) ||
                                 val.Contains(".cmd", StringComparison.OrdinalIgnoreCase) ||
                                 val.Contains("powershell", StringComparison.OrdinalIgnoreCase);
            return (suspiciousVal ? ThreatRiskLevel.Critical : ThreatRiskLevel.High,
                "T1547.001", "Registry Run Keys / Startup Folder",
                "Khóa tự khởi động Run/RunOnce — cơ chế persistence phổ biến nhất của Trojan/Malware.");
        }

        if (rec.Category.Equals("Proxy", StringComparison.OrdinalIgnoreCase))
        {
            return (ThreatRiskLevel.High, "T1090.001", "Internal Proxy Hijack",
                "Thay đổi Proxy Internet Settings để chuyển hướng lưu lượng mạng qua máy chủ lạ.");
        }

        return (ThreatRiskLevel.Medium, "T1112", "Modify Registry", "Giá trị Registry thay đổi so với snapshot.");
    }

    private static string ShortHash(string hash) =>
        string.IsNullOrEmpty(hash) ? "N/A" : hash.Length > 12 ? hash[..12] + "..." : hash;
}
