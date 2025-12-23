// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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

namespace TimeMachineNG.Tests;

public static class Program
{
    public static int Main()
    {
        Console.OutputEncoding = Encoding.UTF8;
        var tests = new (string Name, Action Run)[]
        {
            ("Test01_LiveCollectors_ReadRealWindowsSystemState", Test01_LiveCollectors_ReadRealWindowsSystemState),
            ("Test02_KtmKernelTransaction_CreateCommitAndRollback", Test02_KtmKernelTransaction_CreateCommitAndRollback),
            ("Test03_AppHive_RegLoadAppKey_And_RegfBinaryHeaderParser", Test03_AppHive_RegLoadAppKey_And_RegfBinaryHeaderParser),
            ("Test04_VolatileRegistryCanary_RegOptionVolatile", Test04_VolatileRegistryCanary_RegOptionVolatile),
            ("Test05_SignedTmngContainer_EcdsaSignature_And_MerkleVerification", Test05_SignedTmngContainer_EcdsaSignature_And_MerkleVerification),
            ("Test06_SignedTmngContainer_RejectsSingleByteTampering_And_RogueCert", Test06_SignedTmngContainer_RejectsSingleByteTampering_And_RogueCert),
            ("Test07_MalwareSimulator_ComboInfection_And_ForensicMitreScoring", Test07_MalwareSimulator_ComboInfection_And_ForensicMitreScoring),
            ("Test08_OneClickTransactionalRollback_WipesAllMalware_KillsImplant_RestoresEncryptedDocs", Test08_OneClickTransactionalRollback_WipesAllMalware_KillsImplant_RestoresEncryptedDocs),
            ("Test09_ExperimentFreezeMode_CoWSession_SimulateRebootWipesAllChanges", Test09_ExperimentFreezeMode_CoWSession_SimulateRebootWipesAllChanges),
            ("Test10_ExperimentFreezeMode_StrictActiveWriteLock_BlocksProtectedFileModification", Test10_ExperimentFreezeMode_StrictActiveWriteLock_BlocksProtectedFileModification),
            ("Test11_CliEndToEnd_DemoCommand", Test11_CliEndToEnd_DemoCommand),
            ("Test12_WpfApp_SmokeTest", Test12_WpfApp_SmokeTest)
        };

        int passed = 0;
        int failed = 0;

        foreach (var (name, run) in tests)
        {
            try
            {
                run();
                Console.ForegroundColor = ConsoleColor.Green;
                Console.WriteLine($"[PASS] {name}");
                Console.ResetColor();
                passed++;
            }
            catch (Exception ex)
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine($"[FAIL] {name}: {ex}");
                Console.ResetColor();
                failed++;
            }
        }

        Console.WriteLine(new string('=', 60));
        Console.WriteLine($"SUMMARY: {passed}/{tests.Length} PASSED, {failed} FAILED");
        return failed == 0 ? 0 : 1;
    }

    private static string NewTempRoot(string prefix) =>
        Path.Combine(Path.GetTempPath(), $"tmng_test_{prefix}_{Guid.NewGuid():N}");

    private static void CleanupDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
    }

    private static void Assert(bool cond, string msg)
    {
        if (!cond) throw new InvalidOperationException($"Assertion failed: {msg}");
    }

    private static void Test01_LiveCollectors_ReadRealWindowsSystemState()
    {
        string root = NewTempRoot("t1");
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            var orchestrator = new SystemSnapshotCollectorOrchestrator(paths, lab);
            var snap = orchestrator.Collect("Test01", SnapshotScopeMode.Hybrid);

            Assert(snap.Drivers.Count > 50, $"Expected >50 real Windows drivers, got {snap.Drivers.Count}");
            Assert(snap.Services.Count > 50, $"Expected >50 real Windows services, got {snap.Services.Count}");
            Assert(snap.HostsSnapshots.Any(h => !h.IsLabArena), "Expected real Windows hosts file snapshot");
            Assert(snap.HostsSnapshots.Any(h => h.IsLabArena), "Expected Lab Arena hosts file snapshot");
            Assert(snap.InstalledApps.Count > 0, "Expected installed apps or startup items");
            Assert(snap.ScheduledTasks.Count > 0, "Expected scheduled tasks");
        }
        finally { CleanupDir(root); }
    }

    private static void Test02_KtmKernelTransaction_CreateCommitAndRollback()
    {
        string root = NewTempRoot("t2");
        try
        {
            Directory.CreateDirectory(root);
            string rollbackFile = Path.Combine(root, "rb_test.txt");
            string commitFile = Path.Combine(root, "cm_test.txt");

            using (var tx1 = new KtmTransactionScope("Test02_Rollback"))
            {
                Assert(tx1.QueryOutcome() == KtmTransactionOutcome.Undetermined, "Fresh Tx should be Undetermined");
                tx1.WriteAllBytesTransacted(rollbackFile, "should disappear"u8.ToArray());
                if (!tx1.UsedNativeKernelTxF)
                {
                    Assert(File.Exists(rollbackFile), "Compensating file should exist before rollback");
                }
                tx1.Rollback();
                Assert(tx1.QueryOutcome() == KtmTransactionOutcome.Aborted, "Outcome after Rollback should be Aborted");
            }
            Assert(!File.Exists(rollbackFile), "Rolled-back file MUST NOT exist after RollbackTransaction");

            using (var tx2 = new KtmTransactionScope("Test02_Commit"))
            {
                tx2.WriteAllBytesTransacted(commitFile, "persisted"u8.ToArray());
                tx2.Commit();
                Assert(tx2.QueryOutcome() == KtmTransactionOutcome.Committed, "Outcome after Commit should be Committed");
            }
            Assert(File.Exists(commitFile) && File.ReadAllText(commitFile) == "persisted", "Committed file MUST persist");
        }
        finally { CleanupDir(root); }
    }

    private static void Test03_AppHive_RegLoadAppKey_And_RegfBinaryHeaderParser()
    {
        string root = NewTempRoot("t3");
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            lab.SetStringValue(@"Software\TestApp", "Marker", "HelloKernelHive");

            var (info, rawBytes) = lab.ExportAndInspectLabHive();
            Assert(info.IsValidMagic && info.Magic == "regf", $"Invalid regf magic: {info.Magic}");
            Assert(info.IsChecksumValid, $"XOR-32 checksum invalid: stored={info.StoredChecksum:X8}, calc={info.CalculatedChecksum:X8}");
            Assert(info.RootCellSignature == "nk", $"Expected root nk cell, got {info.RootCellSignature}");
            Assert(info.Hbins.Count >= 1, "Expected at least 1 hbin block");

            // Corrupt 1 byte in regf header and verify checksum mismatch detection
            byte[] corrupted = rawBytes.ToArray();
            corrupted[0x14] ^= 0x01;
            var badInfo = HiveBinaryInspector.ParseBytes("corrupt.hiv", corrupted);
            Assert(!badInfo.IsChecksumValid, "Corrupting 1 header byte MUST fail XOR-32 checksum verification");
        }
        finally { CleanupDir(root); }
    }

    private static void Test04_VolatileRegistryCanary_RegOptionVolatile()
    {
        string root = NewTempRoot("t4");
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            string sid = "sess_test04";
            bool created = lab.TryCreateVolatileCanary(sid);
            if (created)
            {
                Assert(lab.TryCheckVolatileCanaryExists(sid), "Volatile canary should exist right after creation");
                lab.DeleteVolatileCanary();
                Assert(!lab.TryCheckVolatileCanaryExists(sid), "Volatile canary should be gone after delete");
            }
            // If HKCU is sandbox-blocked, TryCreateVolatileCanary cleanly returns false without throwing.
        }
        finally { CleanupDir(root); }
    }

    private static void Test05_SignedTmngContainer_EcdsaSignature_And_MerkleVerification()
    {
        string root = NewTempRoot("t5");
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            using var signer = new SnapshotSigner(paths);
            var orchestrator = new SystemSnapshotCollectorOrchestrator(paths, lab);
            var snap = orchestrator.Collect("SignedTest", SnapshotScopeMode.LabArena);

            string file = Path.Combine(paths.SnapshotsDir, "signed.tmng");
            TmngContainerSerializer.SaveSigned(snap, signer, file);

            var (loaded, summary) = TmngContainerSerializer.LoadAndVerify(file, signer.PublicTrustCertificate);
            Assert(summary.SignatureValid && summary.MerkleRootValid && summary.TrustRootMatched, "Signature & Merkle should verify");
            Assert(loaded.SnapshotId == snap.SnapshotId, "SnapshotId mismatch");
        }
        finally { CleanupDir(root); }
    }

    private static void Test06_SignedTmngContainer_RejectsSingleByteTampering_And_RogueCert()
    {
        string root = NewTempRoot("t6");
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            using var signer = new SnapshotSigner(paths);
            var orchestrator = new SystemSnapshotCollectorOrchestrator(paths, lab);
            var snap = orchestrator.Collect("TamperTarget", SnapshotScopeMode.LabArena);

            string clean = Path.Combine(paths.SnapshotsDir, "clean.tmng");
            string tamperedPayload = Path.Combine(paths.SnapshotsDir, "tampered_payload.tmng");
            string tamperedSig = Path.Combine(paths.SnapshotsDir, "tampered_sig.tmng");
            TmngContainerSerializer.SaveSigned(snap, signer, clean);

            TmngContainerSerializer.CreateTamperedCopyForDemo(clean, tamperedPayload, flipInPayload: true);
            TmngContainerSerializer.CreateTamperedCopyForDemo(clean, tamperedSig, flipInPayload: false);

            bool caughtPayload = false;
            try { TmngContainerSerializer.LoadAndVerify(tamperedPayload, signer.PublicTrustCertificate); }
            catch (SnapshotTamperedException) { caughtPayload = true; }
            Assert(caughtPayload, "1-byte payload tamper MUST throw SnapshotTamperedException");

            bool caughtSig = false;
            try { TmngContainerSerializer.LoadAndVerify(tamperedSig, signer.PublicTrustCertificate); }
            catch (SnapshotTamperedException) { caughtSig = true; }
            Assert(caughtSig, "1-byte signature tamper MUST throw SnapshotTamperedException");

            // Rogue certificate check
            using var rogueKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest("CN=Rogue", rogueKey, HashAlgorithmName.SHA256);
            using var rogueCert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
            bool caughtRogue = false;
            try { TmngContainerSerializer.LoadAndVerify(clean, rogueCert); }
            catch (SnapshotTamperedException ex) when (ex.Reason == TamperReason.UntrustedSignerCertificate) { caughtRogue = true; }
            Assert(caughtRogue, "Mismatched trust root certificate MUST be rejected");
        }
        finally { CleanupDir(root); }
    }

    private static void Test07_MalwareSimulator_ComboInfection_And_ForensicMitreScoring()
    {
        string root = NewTempRoot("t7");
        int? spawnedPid = null;
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            var orchestrator = new SystemSnapshotCollectorOrchestrator(paths, lab);
            var baseline = orchestrator.Collect("Clean", SnapshotScopeMode.LabArena);

            var sim = new SafeMalwareSimulator(paths, lab);
            var simReport = sim.RunScenario(MalwareScenario.ComboAll);
            spawnedPid = simReport.SpawnedImplantPid;

            var infected = orchestrator.Collect("Infected", SnapshotScopeMode.LabArena);
            var diff = SnapshotDiffEngine.Compare(baseline, infected);

            Assert(diff.ThreatScore >= 90, $"Expected ThreatScore >= 90, got {diff.ThreatScore}");
            var mitres = diff.Items.Select(i => i.MitreTechniqueId).ToHashSet();
            foreach (var expected in new[] { "T1547.001", "T1546.012", "T1548.002", "T1565.001", "T1486" })
            {
                Assert(mitres.Contains(expected), $"Expected MITRE {expected} in forensic diff");
            }
        }
        finally
        {
            KillPidIfAlive(spawnedPid);
            CleanupDir(root);
        }
    }

    private static void Test08_OneClickTransactionalRollback_WipesAllMalware_KillsImplant_RestoresEncryptedDocs()
    {
        string root = NewTempRoot("t8");
        int? spawnedPid = null;
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            using var signer = new SnapshotSigner(paths);
            var orchestrator = new SystemSnapshotCollectorOrchestrator(paths, lab);
            var baseline = orchestrator.Collect("Clean", SnapshotScopeMode.LabArena);

            string docPath = Path.Combine(paths.ArenaDocumentsDir, "BaoCao_TaiChinh_2026.txt");
            string origHash = StoragePaths.ComputeFileSha256Hex(docPath);

            string snapFile = Path.Combine(paths.SnapshotsDir, "clean.tmng");
            TmngContainerSerializer.SaveSigned(baseline, signer, snapFile);

            var sim = new SafeMalwareSimulator(paths, lab);
            spawnedPid = sim.RunScenario(MalwareScenario.ComboAll).SpawnedImplantPid;

            Assert(!File.Exists(docPath) && File.Exists(docPath + ".locked_demo"), "Ransomware should have encrypted doc");

            var rollback = new TransactionalRollbackEngine(paths, lab, signer);
            var res = rollback.ExecuteOneClickRollback(snapFile);

            Assert(res.Success, "Rollback should succeed with 0 remaining LabArena diffs");
            Assert(res.PostRollbackLabDiffCount == 0, $"Expected 0 remaining diffs, got {res.PostRollbackLabDiffCount}");
            Assert(File.Exists(docPath) && StoragePaths.ComputeFileSha256Hex(docPath) == origHash, "Document SHA-256 MUST match original byte-for-byte");
            Assert(!File.Exists(docPath + ".locked_demo"), ".locked_demo artifact MUST be deleted");
            if (spawnedPid.HasValue)
            {
                bool stillAlive = true;
                try { using var p = Process.GetProcessById(spawnedPid.Value); stillAlive = !p.HasExited; }
                catch { stillAlive = false; }
                Assert(!stillAlive, $"Implant PID {spawnedPid.Value} MUST be terminated by rollback");
            }
        }
        finally
        {
            KillPidIfAlive(spawnedPid);
            CleanupDir(root);
        }
    }

    private static void Test09_ExperimentFreezeMode_CoWSession_SimulateRebootWipesAllChanges()
    {
        string root = NewTempRoot("t9");
        int? spawnedPid = null;
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            using var signer = new SnapshotSigner(paths);
            ArenaWorkspaceInitializer.EnsureSeeded(paths, lab);

            using var freeze = new ExperimentFreezeEngine(paths, lab, signer);
            var manifest = freeze.EnableFreeze(activeWriteLock: false);
            Assert(manifest.IsFrozen, "Freeze mode should be active");

            var sim = new SafeMalwareSimulator(paths, lab);
            spawnedPid = sim.RunScenario(MalwareScenario.ComboAll).SpawnedImplantPid;
            File.WriteAllText(Path.Combine(paths.ArenaDocumentsDir, "rogue_app_install.txt"), "junk");

            var rb = freeze.SimulateRebootOrBootCheck(keepFrozenAfterReboot: false);
            Assert(rb.Success && rb.PostRollbackLabDiffCount == 0, "SimulateReboot must restore 0 diffs");
            Assert(!File.Exists(Path.Combine(paths.ArenaDocumentsDir, "rogue_app_install.txt")), "Ephemeral file must be wiped");
            Assert(!freeze.GetStatus().IsFrozen, "Freeze status should be cleared after reboot without keepFrozen");
        }
        finally
        {
            KillPidIfAlive(spawnedPid);
            CleanupDir(root);
        }
    }

    private static void Test10_ExperimentFreezeMode_StrictActiveWriteLock_BlocksProtectedFileModification()
    {
        string root = NewTempRoot("t10");
        try
        {
            var paths = new StoragePaths(root);
            using var lab = new LabRegistryArena(paths);
            using var signer = new SnapshotSigner(paths);
            ArenaWorkspaceInitializer.EnsureSeeded(paths, lab);

            string protectedDoc = Path.Combine(paths.ArenaDocumentsDir, "BaoCao_TaiChinh_2026.txt");
            string origHash = StoragePaths.ComputeFileSha256Hex(protectedDoc);

            using var freeze = new ExperimentFreezeEngine(paths, lab, signer);
            freeze.EnableFreeze(activeWriteLock: true);

            bool blocked = false;
            try
            {
                File.WriteAllText(protectedDoc, "ENCRYPTED_BY_RANSOMWARE");
            }
            catch (IOException) { blocked = true; }
            catch (UnauthorizedAccessException) { blocked = true; }

            Assert(blocked, "Strict Active Write-Lock MUST block overwriting protected document at OS kernel level");
            Assert(StoragePaths.ComputeFileSha256Hex(protectedDoc) == origHash, "Protected file content MUST remain unchanged");

            freeze.DisableFreeze();
        }
        finally { CleanupDir(root); }
    }

    private static void Test11_CliEndToEnd_DemoCommand()
    {
        string root = NewTempRoot("t11");
        try
        {
            string cliExe = LocateSiblingExe("TimeMachineNG.CLI", "tmng.exe");
            var psi = new ProcessStartInfo(cliExe, "demo")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.Environment["TMNG_DATA_ROOT"] = root;

            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start tmng.exe");
            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(30000);

            Assert(proc.ExitCode == 0, $"tmng demo exited with {proc.ExitCode}: {stderr}\n{stdout}");
            Assert(stdout.Contains("RemainingLabDiffs=0", StringComparison.Ordinal), "Expected RemainingLabDiffs=0 in tmng demo output");
        }
        finally { CleanupDir(root); }
    }

    private static void Test12_WpfApp_SmokeTest()
    {
        string root = NewTempRoot("t12");
        try
        {
            string wpfExe = LocateSiblingExe("TimeMachineNG.App", "TimeMachineNG.exe");
            var psi = new ProcessStartInfo(wpfExe, "--smoke-test")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.Environment["TMNG_DATA_ROOT"] = root;

            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start TimeMachineNG.exe");
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(20000);
            Assert(proc.ExitCode == 0, $"TimeMachineNG.exe --smoke-test exited with {proc.ExitCode}: {stderr}");
        }
        finally { CleanupDir(root); }
    }

    private static string LocateSiblingExe(string projectFolder, string exeName)
    {
        // From tests/TimeMachineNG.Tests/bin/Release/net10.0-windows/
        string candidate = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, $@"..\..\..\..\..\src\{projectFolder}\bin\Release\net10.0-windows\{exeName}"));
        if (File.Exists(candidate)) return candidate;
        string debugCandidate = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, $@"..\..\..\..\..\src\{projectFolder}\bin\Debug\net10.0-windows\{exeName}"));
        if (File.Exists(debugCandidate)) return debugCandidate;
        throw new FileNotFoundException($"Could not locate {exeName} at {candidate}");
    }

    private static void KillPidIfAlive(int? pid)
    {
        if (!pid.HasValue) return;
        try
        {
            using var p = Process.GetProcessById(pid.Value);
            if (!p.HasExited) p.Kill(entireProcessTree: true);
        }
        catch { }
    }
}
