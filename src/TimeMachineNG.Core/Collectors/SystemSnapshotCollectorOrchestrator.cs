// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public sealed class SystemSnapshotCollectorOrchestrator
{
    private readonly StoragePaths _paths;
    private readonly LabRegistryArena _labArena;

    public SystemSnapshotCollectorOrchestrator(StoragePaths paths, LabRegistryArena labArena)
    {
        _paths = paths;
        _labArena = labArena;
    }

    public SystemSnapshotManifest Collect(string label, SnapshotScopeMode scope = SnapshotScopeMode.Hybrid, Action<string>? progress = null)
    {
        ArenaWorkspaceInitializer.EnsureSeeded(_paths, _labArena);

        progress?.Invoke("Collecting Registry Persistence hot-zones...");
        var regEntries = RegistryPersistenceCollector.Collect(scope, _labArena);

        progress?.Invoke("Collecting Kernel & FS Drivers...");
        var drivers = DriversCollector.Collect(scope, _paths, _labArena);

        progress?.Invoke("Collecting Windows Services...");
        var services = ServicesCollector.Collect(scope, _paths, _labArena);

        progress?.Invoke("Collecting Installed Apps & Startup items...");
        var apps = InstalledAppsCollector.Collect(scope, _paths, _labArena);

        progress?.Invoke("Collecting Hosts & Proxy configuration...");
        var hosts = HostsAndNetworkCollector.Collect(scope, _paths, _labArena);

        progress?.Invoke("Collecting Scheduled Tasks...");
        var tasks = ScheduledTasksCollector.Collect(scope, _paths, _labArena);

        progress?.Invoke("Backing up tracked Arena documents & artifacts...");
        var trackedFiles = CollectTrackedArenaFiles();

        progress?.Invoke("Inspecting LabHive.hiv (regf/hbin)...");
        var (hiveInfo, hiveBytes) = _labArena.ExportAndInspectLabHive();

        var privs = VssSnapshotBridge.InspectPrivilegesAndUwf();

        return new SystemSnapshotManifest
        {
            SnapshotId = Guid.NewGuid().ToString("D"),
            Label = label,
            CreatedAtUtc = DateTime.UtcNow,
            MachineName = Environment.MachineName,
            OsVersion = Environment.OSVersion.VersionString,
            UserName = Environment.UserName,
            IsElevatedAdmin = privs.IsElevatedAdministrator,
            ScopeMode = scope,
            LabHiveHeaderSummary = hiveInfo,
            LabHiveRawBase64 = Convert.ToBase64String(hiveBytes),
            RegistryEntries = regEntries,
            Drivers = drivers,
            Services = services,
            InstalledApps = apps,
            HostsSnapshots = hosts,
            ScheduledTasks = tasks,
            TrackedFiles = trackedFiles
        };
    }

    private List<TrackedFileBlob> CollectTrackedArenaFiles()
    {
        var blobs = new List<TrackedFileBlob>();
        var foldersToTrack = new[]
        {
            ("Documents", _paths.ArenaDocumentsDir),
            ("Desktop", _paths.ArenaDesktopDir),
            ("Startup", _paths.ArenaStartupDir),
            ("AppDataRoaming", _paths.ArenaAppDataRoamingDir),
            ("System32DriversEtc", _paths.ArenaDriversEtcDir),
            ("ScheduledTasks", _paths.ArenaScheduledTasksDir),
            ("Drivers", _paths.ArenaDriversDir)
        };

        foreach (var (logicalFolder, dirPath) in foldersToTrack)
        {
            if (!Directory.Exists(dirPath)) continue;
            foreach (var file in Directory.EnumerateFiles(dirPath, "*", SearchOption.AllDirectories))
            {
                try
                {
                    var fi = new FileInfo(file);
                    if (fi.Length > 2 * 1024 * 1024) continue;
                    byte[] raw = File.ReadAllBytes(file);
                    string rel = Path.GetRelativePath(_paths.ArenaDir, file);
                    blobs.Add(new TrackedFileBlob
                    {
                        LogicalPath = rel,
                        PhysicalPath = file,
                        Sha256 = StoragePaths.ComputeSha256Hex(raw),
                        SizeBytes = raw.Length,
                        LastWriteUtc = fi.LastWriteTimeUtc,
                        RawContentBase64 = Convert.ToBase64String(raw),
                        IsLabArena = true
                    });
                }
                catch { }
            }
        }

        return blobs;
    }
}
