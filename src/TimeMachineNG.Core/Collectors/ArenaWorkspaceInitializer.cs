// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Buffers.Binary;
using System.Text;
using TimeMachineNG.Core.Internals;

namespace TimeMachineNG.Core.Collectors;

/// <summary>
/// Seeds the Safe Malware Lab Arena with realistic clean user documents, clean hosts file,
/// and clean baseline registry values inside LabHive.hiv / HKCU mirror.
/// </summary>
public static class ArenaWorkspaceInitializer
{
    public static void EnsureSeeded(StoragePaths paths, LabRegistryArena labArena)
    {
        paths.EnsureDirectories();

        SeedDocumentIfMissing(
            Path.Combine(paths.ArenaDocumentsDir, "BaoCao_TaiChinh_2026.txt"),
            """
            ============================================================
            BAO CAO TAI CHINH QUY IV / 2026 - CONG TY CO PHAN SAO VIET
            ============================================================
            Doanh thu thuan: 128,450,000,000 VND
            Loi nhuan truoc thue: 24,900,000,000 VND
            Tai khoan ngan hang du phong: VCB-0011-0045-8821
            Trang thai: TAI LIEU SACH - CHUA BI MA HOA
            """);

        SeedDocumentIfMissing(
            Path.Combine(paths.ArenaDocumentsDir, "KeHoach_DuAn_BiMat.md"),
            """
            # Ke Hoach Du An TimeMachine-NG (Internal)
            - Muc tieu: Khoi phuc he thong Windows trong < 1 giay bang Kernel Transaction Manager (ktmw32).
            - Kiem tra chu ky ECDSA P-256 + SHA-256 Merkle Tree truoc khi hoan nguyen.
            - Bao ve Registry Hives, Drivers, Services, Hosts, Scheduled Tasks.
            """);

        SeedDocumentIfMissing(
            Path.Combine(paths.ArenaDocumentsDir, "DanhSach_KhachHang.csv"),
            """
            Id,TenKhachHang,Email,HangThanhVien
            1001,Nguyen Van An,an.nguyen@example.vn,Enterprise
            1002,Tran Thi Binh,binh.tran@example.vn,VIP
            1003,Le Hoang Cuong,cuong.le@example.vn,Standard
            """);

        if (!File.Exists(paths.ArenaHostsFile))
        {
            File.WriteAllText(paths.ArenaHostsFile,
                "# Copyright (c) 1993-2009 Microsoft Corp.\n" +
                "# TimeMachine-NG Lab Arena Clean Hosts Baseline\n" +
                "127.0.0.1       localhost\n" +
                "::1             localhost\n",
                Encoding.UTF8);
        }

        string baselineTaskXml = Path.Combine(paths.ArenaScheduledTasksDir, "WindowsDefender_QuickScan_Baseline.xml");
        if (!File.Exists(baselineTaskXml))
        {
            File.WriteAllText(baselineTaskXml,
                """
                <?xml version="1.0" encoding="UTF-8"?>
                <Task version="1.2">
                  <RegistrationInfo><Author>Microsoft Corporation</Author></RegistrationInfo>
                  <Triggers><CalendarTrigger><StartBoundary>2026-01-01T09:00:00</StartBoundary></CalendarTrigger></Triggers>
                  <Principals><Principal><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
                  <Actions><Exec><Command>MpCmdRun.exe</Command><Arguments>-Scan -ScanType 1</Arguments></Exec></Actions>
                </Task>
                """,
                Encoding.UTF8);
        }

        // Seed clean baseline registry values in LabHive.hiv if empty
        var existing = labArena.ReadAllEntries();
        if (!existing.Any(e => e.HiveAndPath.EndsWith("Winlogon", StringComparison.OrdinalIgnoreCase)))
        {
            labArena.SetStringValue(@"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", "explorer.exe");
            labArena.SetStringValue(@"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", @"C:\Windows\system32\userinit.exe,");
            labArena.SetDwordValue(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyEnable", 0);
        }
    }

    private static void SeedDocumentIfMissing(string path, string content)
    {
        if (!File.Exists(path))
        {
            File.WriteAllText(path, content.Replace("\r\n", "\n"), Encoding.UTF8);
        }
    }
}
