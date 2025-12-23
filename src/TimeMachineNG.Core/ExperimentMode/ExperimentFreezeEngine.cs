// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using TimeMachineNG.Core.Collectors;
using TimeMachineNG.Core.Crypto;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;
using TimeMachineNG.Core.Rollback;

namespace TimeMachineNG.Core.ExperimentMode;

public sealed record FreezeSessionManifest
{
    public bool IsFrozen { get; init; }
    public string SessionId { get; init; } = string.Empty;
    public DateTime EnabledAtUtc { get; init; }
    public bool ActiveWriteLockEnabled { get; init; }
    public bool VolatileCanaryCreatedInKernelRam { get; init; }
    public bool RunOnceHookRegistered { get; init; }
    public long BootEpochTicks { get; init; }
    public string BaselineSnapshotPath { get; init; } = string.Empty;
}

public sealed record EphemeralWriteEvent(DateTime TimestampUtc, string Source, string Action, string TargetPath, bool Blocked);

/// <summary>
/// "Chế Độ Thí Nghiệm" — Mini Deep Freeze for Windows.
/// Mode A: CoW Session Freeze with REG_OPTION_VOLATILE kernel RAM canary + ephemeral write journal + auto-wipe on reboot.
/// Mode B: Strict Active Write-Lock holding exclusive FILE_SHARE_READ kernel handles on protected files
///         and real-time FileSystemWatcher / RegNotifyChangeKeyValue write interception.
/// </summary>
public sealed class ExperimentFreezeEngine : IDisposable
{
    private static readonly JsonSerializerOptions IndentedJsonOptions = new() { WriteIndented = true };
    private readonly StoragePaths _paths;
    private readonly LabRegistryArena _labArena;
    private readonly SnapshotSigner _signer;
    private readonly List<FileStream> _lockedFileHandles = new();
    private readonly List<EphemeralWriteEvent> _journalBuffer = new();
    private readonly object _lock = new();

    private FileSystemWatcher? _fsWatcher;
    private CancellationTokenSource? _regWatcherCts;
    private bool _disposed;

    public event Action<EphemeralWriteEvent>? OnWriteIntercepted;

    public ExperimentFreezeEngine(StoragePaths paths, LabRegistryArena labArena, SnapshotSigner signer)
    {
        _paths = paths;
        _labArena = labArena;
        _signer = signer;
    }

    public FreezeSessionManifest GetStatus()
    {
        if (!File.Exists(_paths.FreezeManifestFile))
        {
            return new FreezeSessionManifest { IsFrozen = false };
        }
        try
        {
            return JsonSerializer.Deserialize<FreezeSessionManifest>(File.ReadAllText(_paths.FreezeManifestFile))
                   ?? new FreezeSessionManifest { IsFrozen = false };
        }
        catch
        {
            return new FreezeSessionManifest { IsFrozen = false };
        }
    }

    public FreezeSessionManifest EnableFreeze(bool activeWriteLock = false)
    {
        ReleaseActiveLocksAndWatchers();

        string sessionId = Guid.NewGuid().ToString("N")[..12];
        var collector = new SystemSnapshotCollectorOrchestrator(_paths, _labArena);
        var baseline = collector.Collect($"DeepFreeze_Baseline_{sessionId}", SnapshotScopeMode.Hybrid);
        TmngContainerSerializer.SaveSigned(baseline, _signer, _paths.FreezeBaselineFile);

        bool volatileOk = _labArena.TryCreateVolatileCanary(sessionId);
        bool runOnceOk = TryRegisterRunOnceHook();
        long bootEpoch = DateTime.UtcNow.Ticks - (Environment.TickCount64 * TimeSpan.TicksPerMillisecond);

        var manifest = new FreezeSessionManifest
        {
            IsFrozen = true,
            SessionId = sessionId,
            EnabledAtUtc = DateTime.UtcNow,
            ActiveWriteLockEnabled = activeWriteLock,
            VolatileCanaryCreatedInKernelRam = volatileOk,
            RunOnceHookRegistered = runOnceOk,
            BootEpochTicks = bootEpoch,
            BaselineSnapshotPath = _paths.FreezeBaselineFile
        };

        File.WriteAllText(_paths.FreezeManifestFile, JsonSerializer.Serialize(manifest, IndentedJsonOptions), Encoding.UTF8);
        File.WriteAllText(_paths.FreezeJournalFile, string.Empty, Encoding.UTF8);

        if (activeWriteLock)
        {
            AcquireKernelWriteLocks();
        }

        StartWatchers(activeWriteLock);
        return manifest;
    }

    /// <summary>
    /// Simulates a Windows reboot (or runs at Windows startup via --on-boot-check):
    /// wipes volatile RAM canary, releases write-locks, rolls back all ephemeral changes to Freeze Baseline,
    /// and clears the session journal.
    /// </summary>
    public RollbackExecutionResult SimulateRebootOrBootCheck(bool keepFrozenAfterReboot = false)
    {
        var status = GetStatus();
        ReleaseActiveLocksAndWatchers();
        _labArena.DeleteVolatileCanary();

        string targetBaseline = !string.IsNullOrEmpty(status.BaselineSnapshotPath) && File.Exists(status.BaselineSnapshotPath)
            ? status.BaselineSnapshotPath
            : _paths.FreezeBaselineFile;

        if (!File.Exists(targetBaseline))
        {
            throw new InvalidOperationException("Không tìm thấy Freeze Baseline để hoàn nguyên.");
        }

        var rollback = new TransactionalRollbackEngine(_paths, _labArena, _signer);
        var result = rollback.ExecuteOneClickRollback(targetBaseline);

        if (File.Exists(_paths.FreezeJournalFile))
        {
            File.WriteAllText(_paths.FreezeJournalFile, string.Empty, Encoding.UTF8);
        }

        if (keepFrozenAfterReboot)
        {
            return result;
        }

        DisableFreeze();
        return result;
    }

    public void DisableFreeze()
    {
        ReleaseActiveLocksAndWatchers();
        _labArena.DeleteVolatileCanary();
        TryRemoveRunOnceHook();

        if (File.Exists(_paths.FreezeManifestFile))
        {
            File.Delete(_paths.FreezeManifestFile);
        }
    }

    public List<EphemeralWriteEvent> ReadWriteJournal()
    {
        var list = new List<EphemeralWriteEvent>();
        if (!File.Exists(_paths.FreezeJournalFile)) return list;
        lock (_lock)
        {
            foreach (var line in File.ReadAllLines(_paths.FreezeJournalFile))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var ev = JsonSerializer.Deserialize<EphemeralWriteEvent>(line);
                    if (ev is not null) list.Add(ev);
                }
                catch { }
            }
        }
        return list;
    }

    private void AcquireKernelWriteLocks()
    {
        lock (_lock)
        {
            var targets = new List<string> { _paths.ArenaHostsFile };
            if (Directory.Exists(_paths.ArenaDocumentsDir))
            {
                targets.AddRange(Directory.EnumerateFiles(_paths.ArenaDocumentsDir));
            }

            foreach (var file in targets)
            {
                if (!File.Exists(file)) continue;
                try
                {
                    // Set ReadOnly attribute + hold exclusive FILE_SHARE_READ kernel handle so writers get ERROR_SHARING_VIOLATION!
                    File.SetAttributes(file, File.GetAttributes(file) | FileAttributes.ReadOnly);
                    var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                    _lockedFileHandles.Add(fs);
                    RecordJournalEvent(new EphemeralWriteEvent(DateTime.UtcNow, "KernelWriteLock", "LOCKED_READONLY_HANDLE", file, Blocked: true));
                }
                catch { }
            }
        }
    }

    private void StartWatchers(bool activeBlock)
    {
        try
        {
            _fsWatcher = new FileSystemWatcher(_paths.ArenaDir)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                EnableRaisingEvents = true
            };

            _fsWatcher.Created += (_, e) => HandleFsEvent("CREATED", e.FullPath, activeBlock);
            _fsWatcher.Changed += (_, e) => HandleFsEvent("MODIFIED", e.FullPath, activeBlock);
            _fsWatcher.Deleted += (_, e) => HandleFsEvent("DELETED", e.FullPath, activeBlock);
        }
        catch { }

        _regWatcherCts = new CancellationTokenSource();
        var token = _regWatcherCts.Token;
        Task.Run(() => RunRegNotifyLoop(activeBlock, token), token);
    }

    private void HandleFsEvent(string action, string fullPath, bool activeBlock)
    {
        if (fullPath.EndsWith("LabHive.hiv", StringComparison.OrdinalIgnoreCase) ||
            fullPath.EndsWith(".LOG", StringComparison.OrdinalIgnoreCase))
            return;

        bool blocked = false;
        if (activeBlock && action == "CREATED" && File.Exists(fullPath))
        {
            // Quarantine/block foreign drops in protected folders
            try
            {
                File.Delete(fullPath);
                blocked = true;
            }
            catch { }
        }

        RecordJournalEvent(new EphemeralWriteEvent(DateTime.UtcNow, "NTFS-Watcher", action, fullPath, blocked));
    }

    private void RunRegNotifyLoop(bool activeBlock, CancellationToken token)
    {
        try
        {
            var watchKey = _labArena.GetOrOpenWatcherHandleForAppHive();
            using var waitEvent = new AutoResetEvent(false);
            while (!token.IsCancellationRequested)
            {
                int rc = NativeMethods.RegNotifyChangeKeyValue(
                    watchKey,
                    bWatchSubtree: true,
                    NativeMethods.REG_NOTIFY_CHANGE_NAME | NativeMethods.REG_NOTIFY_CHANGE_LAST_SET,
                    waitEvent.SafeWaitHandle,
                    fAsynchronous: true);

                if (rc != NativeMethods.ERROR_SUCCESS) break;

                int signaled = WaitHandle.WaitAny([waitEvent, token.WaitHandle], 1000);
                if (signaled == 0)
                {
                    RecordJournalEvent(new EphemeralWriteEvent(
                        DateTime.UtcNow,
                        "RegNotifyChangeKeyValue",
                        activeBlock ? "REGISTRY_WRITE_LOGGED" : "REGISTRY_MUTATION",
                        _paths.ArenaLabHiveFile,
                        Blocked: false));
                }
            }
        }
        catch { }
    }

    private void RecordJournalEvent(EphemeralWriteEvent ev)
    {
        lock (_lock)
        {
            _journalBuffer.Add(ev);
            try
            {
                File.AppendAllText(_paths.FreezeJournalFile, JsonSerializer.Serialize(ev) + "\n", Encoding.UTF8);
            }
            catch { }
        }
        OnWriteIntercepted?.Invoke(ev);
    }

    private void ReleaseActiveLocksAndWatchers()
    {
        if (_fsWatcher is not null)
        {
            _fsWatcher.EnableRaisingEvents = false;
            _fsWatcher.Dispose();
            _fsWatcher = null;
        }

        if (_regWatcherCts is not null)
        {
            _regWatcherCts.Cancel();
            _regWatcherCts.Dispose();
            _regWatcherCts = null;
        }

        lock (_lock)
        {
            foreach (var fs in _lockedFileHandles)
            {
                string path = fs.Name;
                try { fs.Dispose(); } catch { }
                try
                {
                    if (File.Exists(path))
                    {
                        var attrs = File.GetAttributes(path);
                        if ((attrs & FileAttributes.ReadOnly) != 0)
                            File.SetAttributes(path, attrs & ~FileAttributes.ReadOnly);
                    }
                }
                catch { }
            }
            _lockedFileHandles.Clear();
        }
    }

    private static bool TryRegisterRunOnceHook()
    {
        try
        {
            string exe = Environment.ProcessPath ?? "tmng.exe";
            if (NativeMethods.RegCreateKeyExW(
                    NativeMethods.HKEY_CURRENT_USER,
                    @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    0, null, NativeMethods.REG_OPTION_NON_VOLATILE,
                    NativeMethods.KEY_ALL_ACCESS, IntPtr.Zero, out var key, out _) == 0)
            {
                using (key)
                {
                    var data = Encoding.Unicode.GetBytes($"\"{exe}\" --on-boot-check\0");
                    return NativeMethods.RegSetValueExW(key, "TimeMachineNG_FreezeRevert", 0, NativeMethods.REG_SZ, data, data.Length) == 0;
                }
            }
        }
        catch { }
        return false;
    }

    private static void TryRemoveRunOnceHook()
    {
        try
        {
            if (NativeMethods.RegOpenKeyExW(
                    NativeMethods.HKEY_CURRENT_USER,
                    @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                    0, NativeMethods.KEY_ALL_ACCESS, out var key) == 0)
            {
                using (key)
                {
                    _ = NativeMethods.RegDeleteValueW(key, "TimeMachineNG_FreezeRevert");
                }
            }
        }
        catch { }
    }

    public void Dispose()
    {
        if (_disposed) return;
        ReleaseActiveLocksAndWatchers();
        _disposed = true;
    }
}
