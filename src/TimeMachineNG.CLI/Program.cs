// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Text;
using TimeMachineNG.Core;
using TimeMachineNG.Core.Collectors;
using TimeMachineNG.Core.Crypto;
using TimeMachineNG.Core.Diff;
using TimeMachineNG.Core.ExperimentMode;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;
using TimeMachineNG.Core.Rollback;
using TimeMachineNG.Core.Simulation;

namespace TimeMachineNG.CLI;

public static class Program
{
    public static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.InputEncoding = Encoding.UTF8;

        if (args.Length > 0 && args[0] == "--benign-implant")
        {
            Thread.Sleep(600_000);
            return 0;
        }

        if (args.Length == 0 || args[0] is "--help" or "-h" or "help" or "/?")
        {
            PrintUsage();
            return 0;
        }

        var paths = new StoragePaths();
        using var labArena = new LabRegistryArena(paths);
        using var signer = new SnapshotSigner(paths);

        string cmd = args[0].ToLowerInvariant();
        try
        {
            return cmd switch
            {
                "status" => CmdStatus(paths, labArena, signer),
                "snapshot" => CmdSnapshot(args[1..], paths, labArena, signer),
                "verify" => CmdVerify(args[1..], signer),
                "tamper-test" => CmdTamperTest(args[1..], paths, signer),
                "diff" => CmdDiff(args[1..], paths, labArena, signer),
                "infect" => CmdInfect(args[1..], paths, labArena),
                "rollback" => CmdRollback(args[1..], paths, labArena, signer),
                "freeze" => CmdFreeze(args[1..], paths, labArena, signer),
                "--on-boot-check" => CmdOnBootCheck(paths, labArena, signer),
                "inspect-hive" => CmdInspectHive(args[1..], labArena),
                "vss" => CmdVss(),
                "demo" => CmdDemo(paths, labArena, signer),
                _ => PrintUsageReturn()
            };
        }
        catch (SnapshotTamperedException tex)
        {
            WriteColor($"[TAMPER BLOCKED] {tex.Reason}: {tex.Message}", ConsoleColor.Red);
            return 2;
        }
        catch (Exception ex)
        {
            WriteColor($"[ERROR] {ex.Message}", ConsoleColor.Red);
            return 1;
        }
    }

    private static int CmdStatus(StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        var privs = VssSnapshotBridge.InspectPrivilegesAndUwf();
        var collector = new SystemSnapshotCollectorOrchestrator(paths, labArena);
        var snap = collector.Collect("LiveStatusProbe");
        using var freeze = new ExperimentFreezeEngine(paths, labArena, signer);
        var freezeStatus = freeze.GetStatus();

        WriteHeader("TIMEMACHINE-NG — SYSTEM STATUS");
        Console.WriteLine($"DataRoot        : {paths.DataRoot}");
        Console.WriteLine($"Admin Elevated  : {privs.IsElevatedAdministrator} | SeBackup={privs.SeBackupPrivilegeEnabled} | SeRestore={privs.SeRestorePrivilegeEnabled}");
        Console.WriteLine($"UWF (uwfmgr)    : {(privs.UwfManagerAvailable ? "Available" : "Not Present on this Windows edition")}");
        Console.WriteLine($"HKCU Lab Mirror : {(labArena.IsHkcuMirrorWritable ? "Writable" : "AppKey Hive Mode (LabHive.hiv)")}");
        Console.WriteLine($"ECDSA TrustRoot : {signer.SignerThumbprint}");
        Console.WriteLine($"Deep Freeze     : {(freezeStatus.IsFrozen ? $"ACTIVE (Session={freezeStatus.SessionId}, WriteLock={freezeStatus.ActiveWriteLockEnabled})" : "OFF")}");
        Console.WriteLine($"Collectors      : Reg={snap.RegistryEntries.Count} | Drivers={snap.Drivers.Count} | Services={snap.Services.Count} | Apps={snap.InstalledApps.Count} | Hosts={snap.HostsSnapshots.Count} | Tasks={snap.ScheduledTasks.Count}");
        return 0;
    }

    private static int CmdSnapshot(string[] args, StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        string label = GetOption(args, "--label") ?? $"Snapshot_{DateTime.Now:yyyyMMdd_HHmmss}";
        string? outPath = GetOption(args, "--out");
        string modeRaw = GetOption(args, "--mode") ?? "hybrid";
        var scope = modeRaw.ToLowerInvariant() switch
        {
            "lab" => SnapshotScopeMode.LabArena,
            "live" => SnapshotScopeMode.LiveSystem,
            _ => SnapshotScopeMode.Hybrid
        };

        var collector = new SystemSnapshotCollectorOrchestrator(paths, labArena);
        var manifest = collector.Collect(label, scope, msg => Console.WriteLine($"  -> {msg}"));
        string dest = outPath ?? Path.Combine(paths.SnapshotsDir, $"snapshot-{DateTime.UtcNow:yyyyMMdd-HHmmss}.tmng");
        TmngContainerSerializer.SaveSigned(manifest, signer, dest);

        WriteColor($"[OK] Signed .tmng created: {dest}", ConsoleColor.Green);
        Console.WriteLine($"     SnapshotId : {manifest.SnapshotId}");
        Console.WriteLine($"     MerkleRoot : {manifest.MerkleRootSha256}");
        Console.WriteLine($"     Size       : {new FileInfo(dest).Length:N0} bytes");
        return 0;
    }

    private static int CmdVerify(string[] args, SnapshotSigner signer)
    {
        string file = args.FirstOrDefault() ?? throw new ArgumentException("Provide path to .tmng file.");
        var (_, summary) = TmngContainerSerializer.LoadAndVerify(file, signer.PublicTrustCertificate);
        WriteColor($"[VERIFIED] {summary.StatusMessage}", ConsoleColor.Green);
        Console.WriteLine($"  Label      : {summary.Header.Label}");
        Console.WriteLine($"  MerkleRoot : {summary.ComputedMerkleRoot}");
        Console.WriteLine($"  Items      : {string.Join(", ", summary.Header.ItemCounts.Select(kv => $"{kv.Key}={kv.Value}"))}");
        return 0;
    }

    private static int CmdTamperTest(string[] args, StoragePaths paths, SnapshotSigner signer)
    {
        string src = args.FirstOrDefault() ?? FindLatestSnapshot(paths);
        string tampered = Path.Combine(paths.SnapshotsDir, "tampered-test-copy.tmng");
        TmngContainerSerializer.CreateTamperedCopyForDemo(src, tampered, flipInPayload: true);
        Console.WriteLine($"Created 1-byte tampered copy: {tampered}");
        try
        {
            TmngContainerSerializer.LoadAndVerify(tampered, signer.PublicTrustCertificate);
            WriteColor("[FAIL] Tamper was not detected!", ConsoleColor.Red);
            return 1;
        }
        catch (SnapshotTamperedException ex)
        {
            WriteColor($"[SUCCESS] Tamper detected & blocked! Reason={ex.Reason}", ConsoleColor.Green);
            Console.WriteLine($"  Detail: {ex.Message}");
            return 0;
        }
        finally
        {
            if (File.Exists(tampered)) File.Delete(tampered);
        }
    }

    private static int CmdDiff(string[] args, StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        string baselineFile = args.FirstOrDefault() ?? FindLatestSnapshot(paths);
        var (baseline, _) = TmngContainerSerializer.LoadAndVerify(baselineFile, signer.PublicTrustCertificate);
        var collector = new SystemSnapshotCollectorOrchestrator(paths, labArena);
        var current = collector.Collect("CurrentState", baseline.ScopeMode);
        var diff = SnapshotDiffEngine.Compare(baseline, current);

        WriteHeader($"FORENSIC DIFF: {baseline.Label} vs Current");
        WriteColor($"Verdict: {diff.RiskVerdict} | ThreatScore={diff.ThreatScore}/100 | Changes={diff.TotalChanges}",
            diff.ThreatScore >= 70 ? ConsoleColor.Red : diff.IsClean ? ConsoleColor.Green : ConsoleColor.Yellow);

        foreach (var item in diff.Items.Take(40))
        {
            Console.WriteLine($"  [{item.RiskLevel,-8}] [{item.MitreTechniqueId,-9}] {item.ChangeType,-8} | {item.Category} | {item.KeyOrPath}");
            Console.WriteLine($"             {item.BeforeSummary}  ==>  {item.AfterSummary}");
        }
        return 0;
    }

    private static int CmdInfect(string[] args, StoragePaths paths, LabRegistryArena labArena)
    {
        string s = GetOption(args, "--scenario") ?? "combo";
        var scenario = s.ToLowerInvariant() switch
        {
            "dropper" => MalwareScenario.DropperAutorun,
            "hijack" => MalwareScenario.BrowserAndHostsHijack,
            "stealth" => MalwareScenario.StealthPersistenceAndRootkit,
            "ransom" => MalwareScenario.MiniRansomwareDemo,
            _ => MalwareScenario.ComboAll
        };

        var sim = new SafeMalwareSimulator(paths, labArena);
        var report = sim.RunScenario(scenario);
        WriteColor($"[INFECTED LAB ARENA] Scenario={scenario}", ConsoleColor.Red);
        foreach (var act in report.ActionsPerformed)
        {
            Console.WriteLine($"  * {act}");
        }
        return 0;
    }

    private static int CmdRollback(string[] args, StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        bool includeLive = args.Contains("--include-live", StringComparer.OrdinalIgnoreCase);
        string baselineFile = args.FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal)) ?? FindLatestSnapshot(paths);
        var engine = new TransactionalRollbackEngine(paths, labArena, signer);
        var res = engine.ExecuteOneClickRollback(baselineFile, includeLive);
        WriteColor($"[ROLLBACK {(res.Success ? "SUCCESS" : "PARTIAL")}] Elapsed={res.ElapsedMilliseconds}ms | TxId={res.KernelTransactionId}",
            res.Success ? ConsoleColor.Green : ConsoleColor.Yellow);
        Console.WriteLine($"  KilledPIDs={string.Join(",", res.KilledProcessIds)} | RestoredReg={res.RestoredRegistryCount} | RestoredFiles={res.RestoredFilesCount} | WipedArtifacts={res.DeletedMalwareArtifactsCount} | RemainingLabDiffs={res.PostRollbackLabDiffCount}");
        return res.Success ? 0 : 1;
    }

    private static int CmdFreeze(string[] args, StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        using var freeze = new ExperimentFreezeEngine(paths, labArena, signer);
        string sub = args.FirstOrDefault()?.ToLowerInvariant() ?? "status";
        switch (sub)
        {
            case "enable":
                bool writeLock = args.Contains("--write-lock", StringComparer.OrdinalIgnoreCase);
                var m = freeze.EnableFreeze(writeLock);
                WriteColor($"[FREEZE ENABLED] Session={m.SessionId} | WriteLock={m.ActiveWriteLockEnabled} | VolatileRAMCanary={m.VolatileCanaryCreatedInKernelRam}", ConsoleColor.Cyan);
                return 0;
            case "simulate-reboot":
                var r = freeze.SimulateRebootOrBootCheck(keepFrozenAfterReboot: false);
                WriteColor($"[REBOOT WIPE COMPLETE] Elapsed={r.ElapsedMilliseconds}ms | RemainingLabDiffs={r.PostRollbackLabDiffCount}", ConsoleColor.Green);
                return r.Success ? 0 : 1;
            case "disable":
                freeze.DisableFreeze();
                WriteColor("[FREEZE DISABLED]", ConsoleColor.Yellow);
                return 0;
            default:
                var st = freeze.GetStatus();
                Console.WriteLine($"IsFrozen={st.IsFrozen} | Session={st.SessionId} | WriteLock={st.ActiveWriteLockEnabled}");
                return 0;
        }
    }

    private static int CmdOnBootCheck(StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        using var freeze = new ExperimentFreezeEngine(paths, labArena, signer);
        var st = freeze.GetStatus();
        if (!st.IsFrozen) return 0;

        bool canaryAlive = st.VolatileCanaryCreatedInKernelRam && _IsCanaryPresent(labArena, st.SessionId);
        if (!canaryAlive)
        {
            var r = freeze.SimulateRebootOrBootCheck(keepFrozenAfterReboot: true);
            WriteColor($"[BOOT-REVERT] Volatile canary vanished across reboot -> Restored clean baseline ({r.ElapsedMilliseconds}ms).", ConsoleColor.Green);
        }
        return 0;

        static bool _IsCanaryPresent(LabRegistryArena arena, string sessionId) => arena.TryCheckVolatileCanaryExists(sessionId);
    }

    private static int CmdInspectHive(string[] args, LabRegistryArena labArena)
    {
        RegfHeaderInfo info;
        if (args.Length > 0 && File.Exists(args[0]))
            info = HiveBinaryInspector.ParseFile(args[0]);
        else
            (info, _) = labArena.ExportAndInspectLabHive();

        WriteHeader("BINARY REGISTRY HIVE (regf / hbin) INSPECTOR");
        Console.WriteLine($"File        : {info.FilePath} ({info.FileSizeBytes:N0} bytes)");
        Console.WriteLine($"Magic       : \"{info.Magic}\" (Valid={info.IsValidMagic})");
        Console.WriteLine($"Sequences   : Primary={info.PrimarySequenceNumber}, Secondary={info.SecondarySequenceNumber} (CleanShutdown={info.IsCleanShutdown})");
        Console.WriteLine($"Version     : {info.MajorVersion}.{info.MinorVersion} | RootCellOffset=0x{info.RootCellOffset:X} (Sig=\"{info.RootCellSignature}\")");
        Console.WriteLine($"Checksum    : Stored=0x{info.StoredChecksum:X8}, Calculated=0x{info.CalculatedChecksum:X8} (Valid={info.IsChecksumValid})");
        Console.WriteLine($"HBINs       : {info.Hbins.Count} block(s)");
        foreach (var h in info.Hbins)
        {
            Console.WriteLine($"  - Offset=0x{h.FileOffset:X}, Size={h.SizeBytes}B, ActiveCells={h.ActiveCellsCount}, FreeCells={h.FreeCellsCount}");
        }
        return 0;
    }

    private static int CmdVss()
    {
        var privs = VssSnapshotBridge.InspectPrivilegesAndUwf();
        var res = VssSnapshotBridge.ListShadowCopies();
        WriteHeader("VOLUME SHADOW COPY (VSS) & PRIVILEGES");
        Console.WriteLine($"Admin={privs.IsElevatedAdministrator} | SeBackup={privs.SeBackupPrivilegeEnabled} | SeRestore={privs.SeRestorePrivilegeEnabled}");
        Console.WriteLine($"VSS Result: {res.DiagnosticMessage}");
        foreach (var s in res.Shadows)
        {
            Console.WriteLine($"  - {s.ShadowCopyId} | {s.OriginalVolume} -> {s.ShadowCopyVolumeDevicePath} ({s.CreationTimeRaw})");
        }
        return 0;
    }

    private static int CmdDemo(StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        WriteHeader("TIMEMACHINE-NG — 'CÔ HOÀN NGUYÊN' DEMO PLAYTHROUGH");
        var collector = new SystemSnapshotCollectorOrchestrator(paths, labArena);

        Console.WriteLine("\n[1/6] Chụp Snapshot hệ thống sạch & ký số ECDSA P-256...");
        var cleanSnap = collector.Collect("Clean_Baseline_Demo", SnapshotScopeMode.Hybrid);
        string snapPath = Path.Combine(paths.SnapshotsDir, "demo-clean-baseline.tmng");
        TmngContainerSerializer.SaveSigned(cleanSnap, signer, snapPath);
        WriteColor($"  [OK] Signed .tmng: {snapPath} | Reg={cleanSnap.RegistryEntries.Count}, Drivers={cleanSnap.Drivers.Count}, Services={cleanSnap.Services.Count}", ConsoleColor.Green);

        Console.WriteLine("\n[2/6] Kiểm tra chống giả mạo 1-Byte Tamper Attack...");
        string tamperPath = Path.Combine(paths.SnapshotsDir, "demo-tampered.tmng");
        TmngContainerSerializer.CreateTamperedCopyForDemo(snapPath, tamperPath);
        try
        {
            TmngContainerSerializer.LoadAndVerify(tamperPath, signer.PublicTrustCertificate);
        }
        catch (SnapshotTamperedException ex)
        {
            WriteColor($"  [BLOCKED] Đã chặn file bị sửa 1 byte! ({ex.Reason})", ConsoleColor.Cyan);
        }
        finally { if (File.Exists(tamperPath)) File.Delete(tamperPath); }

        Console.WriteLine("\n[3/6] Thả Combo Malware 4 tầng (Dropper + Hosts/Proxy Hijack + UAC/IFEO/Rootkit + Ransomware)...");
        var sim = new SafeMalwareSimulator(paths, labArena);
        var infectReport = sim.RunScenario(MalwareScenario.ComboAll);
        foreach (var act in infectReport.ActionsPerformed) Console.WriteLine($"  * {act}");

        Console.WriteLine("\n[4/6] Quét pháp y & ánh xạ MITRE ATT&CK...");
        var infectedSnap = collector.Collect("Infected_State", SnapshotScopeMode.Hybrid);
        var diff = SnapshotDiffEngine.Compare(cleanSnap, infectedSnap);
        WriteColor($"  [ALERT] {diff.RiskVerdict} | ThreatScore={diff.ThreatScore}/100 | TotalChanges={diff.TotalChanges}", ConsoleColor.Red);
        foreach (var item in diff.Items.Take(8))
        {
            Console.WriteLine($"    - [{item.RiskLevel}] [{item.MitreTechniqueId}] {item.Category}: {item.KeyOrPath}");
        }

        Console.WriteLine("\n[5/6] Bấm nút HOÀN NGUYÊN 1-CLICK (ktmw32.dll Kernel Transaction)...");
        var rollback = new TransactionalRollbackEngine(paths, labArena, signer);
        var rbResult = rollback.ExecuteOneClickRollback(snapPath);
        WriteColor($"  [CLEAN] Hoàn nguyên xong trong {rbResult.ElapsedMilliseconds} ms! KilledPIDs={string.Join(",", rbResult.KilledProcessIds)} | RestoredFiles={rbResult.RestoredFilesCount} | WipedArtifacts={rbResult.DeletedMalwareArtifactsCount} | RemainingLabDiffs={rbResult.PostRollbackLabDiffCount}", ConsoleColor.Green);

        Console.WriteLine("\n[6/6] Thử Chế Độ Thí Nghiệm (Deep Freeze Mini) -> Nhiễm lại -> Simulate Reboot -> Sạch 0 diff...");
        using var freeze = new ExperimentFreezeEngine(paths, labArena, signer);
        var fz = freeze.EnableFreeze(activeWriteLock: false);
        sim.RunScenario(MalwareScenario.MiniRansomwareDemo);
        var fzRb = freeze.SimulateRebootOrBootCheck(keepFrozenAfterReboot: false);
        WriteColor($"  [DEEP FREEZE REBOOT WIPE] Session={fz.SessionId} | RemainingLabDiffs={fzRb.PostRollbackLabDiffCount} | Elapsed={fzRb.ElapsedMilliseconds}ms", ConsoleColor.Green);

        WriteHeader("DEMO HOÀN TẤT — MÁY SẠCH NHƯ CHƯA TỪNG NHIỄM!");
        return 0;
    }

    private static string FindLatestSnapshot(StoragePaths paths)
    {
        var latest = Directory.EnumerateFiles(paths.SnapshotsDir, "*.tmng")
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .FirstOrDefault();
        return latest ?? throw new FileNotFoundException("Chưa có file .tmng nào trong kho Snapshots. Hãy chạy `tmng snapshot` trước.");
    }

    private static string? GetOption(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static void WriteHeader(string title)
    {
        Console.WriteLine(new string('=', 72));
        WriteColor($"  {title}", ConsoleColor.Cyan);
        Console.WriteLine(new string('=', 72));
    }

    private static void WriteColor(string text, ConsoleColor color)
    {
        var prev = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(text);
        Console.ForegroundColor = prev;
    }

    private static int PrintUsageReturn()
    {
        PrintUsage();
        return 1;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
        TimeMachine-NG ("Cô Hoàn Nguyên" của Windows) CLI
        Usage:
          tmng status
          tmng snapshot [--label <text>] [--out <file.tmng>] [--mode hybrid|lab|live]
          tmng verify <file.tmng>
          tmng tamper-test [<file.tmng>]
          tmng diff [<baseline.tmng>]
          tmng infect [--scenario dropper|hijack|stealth|ransom|combo]
          tmng rollback [<baseline.tmng>] [--include-live]
          tmng freeze enable [--write-lock] | status | simulate-reboot | disable
          tmng inspect-hive [<hiveFile>]
          tmng vss list
          tmng demo
        """);
    }
}
