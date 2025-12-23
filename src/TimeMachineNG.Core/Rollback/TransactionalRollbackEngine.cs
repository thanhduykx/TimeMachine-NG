// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Diagnostics;
using TimeMachineNG.Core.Collectors;
using TimeMachineNG.Core.Crypto;
using TimeMachineNG.Core.Diff;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Rollback;

public sealed record RollbackExecutionResult
{
    public bool Success { get; init; }
    public Guid KernelTransactionId { get; init; }
    public bool UsedNativeTxR { get; init; }
    public bool UsedNativeTxF { get; init; }
    public string AutoBackupPath { get; init; } = string.Empty;
    public List<int> KilledProcessIds { get; init; } = new();
    public int RestoredRegistryCount { get; init; }
    public int RestoredFilesCount { get; init; }
    public int DeletedMalwareArtifactsCount { get; init; }
    public int PostRollbackLabDiffCount { get; init; }
    public long ElapsedMilliseconds { get; init; }
    public List<string> DetailedLog { get; init; } = new();
}

public sealed class TransactionalRollbackEngine
{
    private readonly StoragePaths _paths;
    private readonly LabRegistryArena _labArena;
    private readonly SnapshotSigner _signer;

    public TransactionalRollbackEngine(StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        _paths = paths;
        _labArena = labArena;
        _signer = signer;
    }

    public RollbackExecutionResult ExecuteOneClickRollback(string signedTmngPath, bool includeLiveSystem = false)
    {
        var sw = Stopwatch.StartNew();
        var log = new List<string>();

        // 1. Verify ECDSA P-256 signature & SHA-256 Merkle Tree (throws SnapshotTamperedException if altered!)
        var (baseline, verification) = TmngContainerSerializer.LoadAndVerify(signedTmngPath, _signer.PublicTrustCertificate);
        log.Add($"[VERIFY] {verification.StatusMessage}");

        // 2. Create pre-rollback automatic safety snapshot
        var collector = new SystemSnapshotCollectorOrchestrator(_paths, _labArena);
        var preRollback = collector.Collect($"Pre-Rollback AutoUndo ({DateTime.Now:HHmmss})", baseline.ScopeMode);
        string autoUndoPath = Path.Combine(_paths.AutoUndoDir, $"pre-rollback-{DateTime.UtcNow:yyyyMMdd-HHmmssfff}.tmng");
        TmngContainerSerializer.SaveSigned(preRollback, _signer, autoUndoPath);
        log.Add($"[BACKUP] Saved pre-rollback safety checkpoint -> {Path.GetFileName(autoUndoPath)}");

        // 3. Terminate active benign implant process(es) spawned by malware demo
        var killedPids = TerminateActiveArenaImplants(log);

        // 4. Open Windows Kernel Transaction (ktmw32.dll)
        int restoredReg = 0;
        int restoredFiles = 0;
        int deletedArtifacts = 0;
        Guid txId;
        bool usedTxR;
        bool usedTxF;

        using (var tx = new KtmTransactionScope($"TimeMachineNG_Rollback_{baseline.SnapshotId[..8]}"))
        {
            txId = tx.TransactionId;

            // 4a. Restore LabHive.hiv / LabRegistryArena exact state
            if (!string.IsNullOrEmpty(baseline.LabHiveRawBase64))
            {
                byte[] priorHiveBytes = File.Exists(_paths.ArenaLabHiveFile) ? File.ReadAllBytes(_paths.ArenaLabHiveFile) : Array.Empty<byte>();
                byte[] targetHiveBytes = Convert.FromBase64String(baseline.LabHiveRawBase64);
                tx.RegisterCompensatingAction(
                    $"[KTM-Hive] Restoring LabHive.hiv ({targetHiveBytes.Length}B)",
                    () =>
                    {
                        if (priorHiveBytes.Length > 0) _labArena.ReplaceLabHiveBytes(priorHiveBytes);
                    });
                _labArena.ReplaceLabHiveBytes(targetHiveBytes);
                restoredReg = baseline.RegistryEntries.Count(e => e.IsLabArena) +
                              preRollback.RegistryEntries.Count(e => e.IsLabArena);
            }
            else
            {
                restoredReg += RestoreLabRegistryEntriesDiffBased(baseline, preRollback, tx);
            }

            // Also sync HKCU mirror if writable
            if (_labArena.IsHkcuMirrorWritable)
            {
                SyncHkcuMirrorToBaseline(baseline, tx);
            }

            // 4b. Delete all foreign files in Arena folders that were NOT in baseline
            var baselinePaths = baseline.TrackedFiles
                .Select(f => Path.GetFullPath(f.PhysicalPath))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (var dir in new[]
            {
                _paths.ArenaDocumentsDir,
                _paths.ArenaDesktopDir,
                _paths.ArenaStartupDir,
                _paths.ArenaAppDataRoamingDir,
                _paths.ArenaDriversEtcDir,
                _paths.ArenaScheduledTasksDir,
                _paths.ArenaDriversDir
            })
            {
                if (!Directory.Exists(dir)) continue;
                foreach (var existingFile in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).ToList())
                {
                    if (!baselinePaths.Contains(Path.GetFullPath(existingFile)))
                    {
                        tx.DeleteFileTransacted(existingFile);
                        deletedArtifacts++;
                        log.Add($"[WIPE] Removed foreign artifact: {Path.GetRelativePath(_paths.ArenaDir, existingFile)}");
                    }
                }
            }

            // 4c. Restore every baseline TrackedFileBlob byte-for-byte
            foreach (var blob in baseline.TrackedFiles)
            {
                byte[] expectedBytes = Convert.FromBase64String(blob.RawContentBase64);
                bool needsRestore = !File.Exists(blob.PhysicalPath) ||
                                    !string.Equals(StoragePaths.ComputeFileSha256Hex(blob.PhysicalPath), blob.Sha256, StringComparison.OrdinalIgnoreCase);

                if (needsRestore)
                {
                    tx.WriteAllBytesTransacted(blob.PhysicalPath, expectedBytes);
                    restoredFiles++;
                    log.Add($"[RESTORE] Restored {blob.LogicalPath} ({expectedBytes.Length}B, SHA256={blob.Sha256[..10]}...)");
                }
            }

            // 4d. Opt-in Live System restoration (when --include-live is passed & privileges permit)
            if (includeLiveSystem)
            {
                restoredFiles += RestoreLiveHostsIfPermitted(baseline, tx, log);
                restoredReg += RestoreLiveRegistryIfPermitted(baseline, preRollback, tx, log);
            }

            tx.Commit();
            usedTxR = tx.UsedNativeKernelTxR;
            usedTxF = tx.UsedNativeKernelTxF;
            log.AddRange(tx.OperationLog);
        }

        // 5. Post-rollback forensic audit
        var postRollback = collector.Collect("Post-Rollback Audit", baseline.ScopeMode);
        var auditDiff = SnapshotDiffEngine.Compare(baseline, postRollback);
        sw.Stop();

        log.Add($"[AUDIT] Post-rollback LabArena diffs = {auditDiff.LabArenaChanges} | Elapsed = {sw.ElapsedMilliseconds} ms");

        return new RollbackExecutionResult
        {
            Success = auditDiff.LabArenaChanges == 0,
            KernelTransactionId = txId,
            UsedNativeTxR = usedTxR,
            UsedNativeTxF = usedTxF,
            AutoBackupPath = autoUndoPath,
            KilledProcessIds = killedPids,
            RestoredRegistryCount = restoredReg,
            RestoredFilesCount = restoredFiles,
            DeletedMalwareArtifactsCount = deletedArtifacts,
            PostRollbackLabDiffCount = auditDiff.LabArenaChanges,
            ElapsedMilliseconds = sw.ElapsedMilliseconds,
            DetailedLog = log
        };
    }

    private List<int> TerminateActiveArenaImplants(List<string> log)
    {
        var killed = new List<int>();
        if (!File.Exists(_paths.ArenaImplantPidFile)) return killed;

        try
        {
            string raw = File.ReadAllText(_paths.ArenaImplantPidFile).Trim();
            if (int.TryParse(raw, out int pid) && pid > 0 && pid != Environment.ProcessId)
            {
                try
                {
                    using var proc = Process.GetProcessById(pid);
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(2000);
                        killed.Add(pid);
                        log.Add($"[KILL] Terminated active implant process PID={pid}");
                    }
                }
                catch { }
            }
        }
        catch { }

        return killed;
    }

    private int RestoreLabRegistryEntriesDiffBased(SystemSnapshotManifest baseline, SystemSnapshotManifest current, KtmTransactionScope tx)
    {
        int count = 0;
        var baseMap = baseline.RegistryEntries.Where(e => e.IsLabArena).ToDictionary(e => e.CompositeKey, StringComparer.OrdinalIgnoreCase);
        foreach (var cur in current.RegistryEntries.Where(e => e.IsLabArena))
        {
            if (!baseMap.ContainsKey(cur.CompositeKey))
            {
                string relPath = cur.HiveAndPath.StartsWith("LABHIVE\\", StringComparison.OrdinalIgnoreCase)
                    ? cur.HiveAndPath["LABHIVE\\".Length..]
                    : cur.HiveAndPath;
                _labArena.DeleteValue(relPath, cur.ValueName == "(Default)" ? null : cur.ValueName);
                count++;
            }
        }

        foreach (var b in baseline.RegistryEntries.Where(e => e.IsLabArena))
        {
            string relPath = b.HiveAndPath.StartsWith("LABHIVE\\", StringComparison.OrdinalIgnoreCase)
                ? b.HiveAndPath["LABHIVE\\".Length..]
                : b.HiveAndPath;
            _labArena.SetValue(relPath, b.ValueName == "(Default)" ? null : b.ValueName, b.ValueKind, Convert.FromBase64String(b.RawValueBase64));
            count++;
        }
        return count;
    }

    private static void SyncHkcuMirrorToBaseline(SystemSnapshotManifest baseline, KtmTransactionScope tx)
    {
        if (NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_CURRENT_USER, @"Software\TimeMachineNG", 0, NativeMethods.KEY_ALL_ACCESS, out var tmRoot) == 0)
        {
            using (tmRoot)
            {
                _ = NativeMethods.RegDeleteTreeW(tmRoot, "LabArena");
            }
        }

        foreach (var entry in baseline.RegistryEntries.Where(e => e.IsLabArena))
        {
            string relPath = entry.HiveAndPath.StartsWith("LABHIVE\\", StringComparison.OrdinalIgnoreCase)
                ? entry.HiveAndPath["LABHIVE\\".Length..]
                : entry.HiveAndPath;
            string hkcuPath = $"{LabRegistryArena.HkcuLabRootSubKey}\\{relPath}";
            tx.TrySetStandardRegistryValueTransacted(
                NativeMethods.HKEY_CURRENT_USER,
                hkcuPath,
                entry.ValueName == "(Default)" ? null : entry.ValueName,
                LabRegistryArena.ToWin32RegType(entry.ValueKind),
                Convert.FromBase64String(entry.RawValueBase64));
        }
    }

    private static int RestoreLiveHostsIfPermitted(SystemSnapshotManifest baseline, KtmTransactionScope tx, List<string> log)
    {
        int count = 0;
        foreach (var h in baseline.HostsSnapshots.Where(x => !x.IsLabArena))
        {
            try
            {
                byte[] expected = Convert.FromBase64String(h.RawBytesBase64);
                string currentHash = File.Exists(h.HostsFilePath) ? StoragePaths.ComputeFileSha256Hex(h.HostsFilePath) : string.Empty;
                if (!string.Equals(currentHash, h.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    tx.WriteAllBytesTransacted(h.HostsFilePath, expected);
                    count++;
                    log.Add($"[LIVE-HOSTS] Restored {h.HostsFilePath}");
                }
            }
            catch (Exception ex)
            {
                log.Add($"[LIVE-HOSTS-SKIP] {h.HostsFilePath}: {ex.Message}");
            }
        }
        return count;
    }

    private static int RestoreLiveRegistryIfPermitted(
        SystemSnapshotManifest baseline,
        SystemSnapshotManifest current,
        KtmTransactionScope tx,
        List<string> log)
    {
        int count = 0;
        var baseMap = baseline.RegistryEntries.Where(e => !e.IsLabArena).ToDictionary(e => e.CompositeKey, StringComparer.OrdinalIgnoreCase);

        foreach (var cur in current.RegistryEntries.Where(e => !e.IsLabArena))
        {
            if (!baseMap.ContainsKey(cur.CompositeKey) && TrySplitHivePath(cur.HiveAndPath, out var root, out var sub))
            {
                if (NativeMethods.RegOpenKeyExW(root, sub, 0, NativeMethods.KEY_ALL_ACCESS, out var key) == 0)
                {
                    using (key)
                    {
                        if (NativeMethods.RegDeleteValueW(key, cur.ValueName == "(Default)" ? null : cur.ValueName) == 0)
                        {
                            count++;
                            log.Add($"[LIVE-REG] Deleted added value {cur.CompositeKey}");
                        }
                    }
                }
            }
        }

        foreach (var b in baseMap.Values)
        {
            if (TrySplitHivePath(b.HiveAndPath, out var root, out var sub))
            {
                if (tx.TrySetStandardRegistryValueTransacted(root, sub, b.ValueName == "(Default)" ? null : b.ValueName, LabRegistryArena.ToWin32RegType(b.ValueKind), Convert.FromBase64String(b.RawValueBase64)))
                {
                    count++;
                }
            }
        }
        return count;
    }

    private static bool TrySplitHivePath(string hiveAndPath, out IntPtr rootHive, out string subKey)
    {
        if (hiveAndPath.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase))
        {
            rootHive = NativeMethods.HKEY_CURRENT_USER;
            subKey = hiveAndPath["HKCU\\".Length..];
            return true;
        }
        if (hiveAndPath.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase))
        {
            rootHive = NativeMethods.HKEY_LOCAL_MACHINE;
            subKey = hiveAndPath["HKLM\\".Length..];
            return true;
        }
        rootHive = IntPtr.Zero;
        subKey = string.Empty;
        return false;
    }
}
