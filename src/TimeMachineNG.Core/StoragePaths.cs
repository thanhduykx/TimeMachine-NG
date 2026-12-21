// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Security.Cryptography;

namespace TimeMachineNG.Core;

/// <summary>
/// Resolves writable storage locations for TimeMachine-NG snapshots, cryptographic keys,
/// safe malware lab arena, and Deep Freeze session state.
/// </summary>
public sealed class StoragePaths
{
    public string DataRoot { get; }
    public string SnapshotsDir { get; }
    public string AutoUndoDir { get; }
    public string KeysDir { get; }
    public string ArenaDir { get; }
    public string ArenaDocumentsDir { get; }
    public string ArenaDesktopDir { get; }
    public string ArenaStartupDir { get; }
    public string ArenaAppDataRoamingDir { get; }
    public string ArenaDriversEtcDir { get; }
    public string ArenaHostsFile { get; }
    public string ArenaScheduledTasksDir { get; }
    public string ArenaDriversDir { get; }
    public string ArenaLabHiveFile { get; }
    public string ArenaImplantPidFile { get; }
    public string FreezeStateDir { get; }
    public string FreezeManifestFile { get; }
    public string FreezeBaselineFile { get; }
    public string FreezeJournalFile { get; }
    public string SigningIdentityFile { get; }
    public string TrustRootCertFile { get; }

    public StoragePaths(string? explicitRoot = null)
    {
        DataRoot = ResolveWritableRoot(explicitRoot);
        SnapshotsDir = Path.Combine(DataRoot, "Snapshots");
        AutoUndoDir = Path.Combine(SnapshotsDir, "AutoUndo");
        KeysDir = Path.Combine(DataRoot, "Keys");
        ArenaDir = Path.Combine(DataRoot, "Arena");
        ArenaDocumentsDir = Path.Combine(ArenaDir, "Documents");
        ArenaDesktopDir = Path.Combine(ArenaDir, "Desktop");
        ArenaStartupDir = Path.Combine(ArenaDir, "Startup");
        ArenaAppDataRoamingDir = Path.Combine(ArenaDir, "AppDataRoaming");
        ArenaDriversEtcDir = Path.Combine(ArenaDir, "System32DriversEtc");
        ArenaHostsFile = Path.Combine(ArenaDriversEtcDir, "hosts");
        ArenaScheduledTasksDir = Path.Combine(ArenaDir, "ScheduledTasks");
        ArenaDriversDir = Path.Combine(ArenaDir, "Drivers");
        ArenaLabHiveFile = Path.Combine(ArenaDir, "LabHive.hiv");
        ArenaImplantPidFile = Path.Combine(ArenaAppDataRoamingDir, "implant.pid");
        FreezeStateDir = Path.Combine(DataRoot, "FreezeState");
        FreezeManifestFile = Path.Combine(FreezeStateDir, "freeze-manifest.json");
        FreezeBaselineFile = Path.Combine(FreezeStateDir, "freeze-baseline.tmng");
        FreezeJournalFile = Path.Combine(FreezeStateDir, "write-journal.jsonl");
        SigningIdentityFile = Path.Combine(KeysDir, "signing-identity.bin");
        TrustRootCertFile = Path.Combine(KeysDir, "trust-root.cer");

        EnsureDirectories();
    }

    public void EnsureDirectories()
    {
        foreach (var dir in new[]
        {
            DataRoot, SnapshotsDir, AutoUndoDir, KeysDir,
            ArenaDir, ArenaDocumentsDir, ArenaDesktopDir, ArenaStartupDir,
            ArenaAppDataRoamingDir, ArenaDriversEtcDir, ArenaScheduledTasksDir,
            ArenaDriversDir, FreezeStateDir
        })
        {
            Directory.CreateDirectory(dir);
        }
    }

    private static string ResolveWritableRoot(string? explicitRoot)
    {
        if (!string.IsNullOrWhiteSpace(explicitRoot))
        {
            var full = Path.GetFullPath(explicitRoot);
            if (IsDirectoryWritable(full)) return full;
        }

        var envRoot = Environment.GetEnvironmentVariable("TMNG_DATA_ROOT");
        if (!string.IsNullOrWhiteSpace(envRoot))
        {
            var full = Path.GetFullPath(envRoot);
            if (IsDirectoryWritable(full)) return full;
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            var candidate = Path.Combine(localAppData, "TimeMachineNG");
            if (IsDirectoryWritable(candidate)) return candidate;
        }

        var baseDirCandidate = Path.Combine(AppContext.BaseDirectory, "TimeMachineData");
        if (IsDirectoryWritable(baseDirCandidate)) return baseDirCandidate;

        return Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "TimeMachineData"));
    }

    private static bool IsDirectoryWritable(string path)
    {
        try
        {
            Directory.CreateDirectory(path);
            var probe = Path.Combine(path, $".probe_{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string ComputeSha256Hex(byte[] data)
    {
        return Convert.ToHexString(SHA256.HashData(data));
    }

    public static string ComputeFileSha256Hex(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        return Convert.ToHexString(SHA256.HashData(fs));
    }
}
