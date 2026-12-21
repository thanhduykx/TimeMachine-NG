// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Text;
using System.Xml.Linq;
using Microsoft.Win32;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public static class ScheduledTasksCollector
{
    public static List<ScheduledTaskRecord> Collect(SnapshotScopeMode scope, StoragePaths paths, LabRegistryArena labArena)
    {
        var tasks = new List<ScheduledTaskRecord>();

        if (scope is SnapshotScopeMode.LiveSystem or SnapshotScopeMode.Hybrid)
        {
            CollectLiveTaskCache(tasks);
            if (tasks.Count == 0)
            {
                CollectLiveTasksFolderFallback(tasks);
            }
            if (tasks.Count == 0)
            {
                CollectLiveSchtasksCliFallback(tasks);
            }
        }

        if (scope is SnapshotScopeMode.LabArena or SnapshotScopeMode.Hybrid)
        {
            CollectLabTasks(paths, labArena, tasks);
        }

        return tasks;
    }

    private static void CollectLiveTaskCache(List<ScheduledTaskRecord> tasks)
    {
        const string treeRoot = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var root = hklm.OpenSubKey(treeRoot, writable: false);
            if (root is null) return;

            WalkTaskTree(root, "\\", tasks);
        }
        catch { }
    }

    private static void CollectLiveTasksFolderFallback(List<ScheduledTaskRecord> tasks)
    {
        string tasksDir = Path.Combine(Environment.SystemDirectory, "Tasks");
        if (!Directory.Exists(tasksDir)) return;
        try
        {
            foreach (var file in Directory.EnumerateFiles(tasksDir, "*", SearchOption.AllDirectories))
            {
                try
                {
                    string rel = Path.GetRelativePath(tasksDir, file);
                    string folder = "\\" + (Path.GetDirectoryName(rel) ?? string.Empty).Trim('\\');
                    string name = Path.GetFileName(rel);
                    byte[] bytes = File.ReadAllBytes(file);
                    ParseTaskXml(Encoding.UTF8.GetString(bytes), out string author, out string cmd, out string args);

                    tasks.Add(new ScheduledTaskRecord
                    {
                        TaskPath = folder == "\\" ? "\\" : folder,
                        TaskName = name,
                        Author = author,
                        Command = cmd,
                        Arguments = args,
                        XmlSha256 = StoragePaths.ComputeSha256Hex(bytes),
                        BackingFilePath = file,
                        IsLabArena = false
                    });
                }
                catch { }
            }
        }
        catch { }
    }

    private static void CollectLiveSchtasksCliFallback(List<ScheduledTaskRecord> tasks)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo("schtasks.exe", "/query /fo CSV /nh")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = System.Diagnostics.Process.Start(psi);
            if (proc is null) return;
            string stdout = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(3000);
            if (proc.ExitCode != 0) return;

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var cols = line.Trim().Split("\",\"");
                if (cols.Length < 3) continue;
                string fullName = cols[0].Trim('"');
                if (!fullName.StartsWith('\\') || !seen.Add(fullName)) continue;

                int idx = fullName.LastIndexOf('\\');
                string folder = idx > 0 ? fullName[..idx] : "\\";
                string name = idx >= 0 ? fullName[(idx + 1)..] : fullName;
                tasks.Add(new ScheduledTaskRecord
                {
                    TaskPath = folder,
                    TaskName = name,
                    State = cols[2].Trim('"'),
                    IsLabArena = false
                });
            }
        }
        catch { }
    }

    private static void WalkTaskTree(RegistryKey current, string currentPath, List<ScheduledTaskRecord> tasks)
    {
        string? taskId = current.GetValue("Id")?.ToString();
        if (!string.IsNullOrEmpty(taskId))
        {
            string trimmed = currentPath.TrimEnd('\\');
            int lastSlash = trimmed.LastIndexOf('\\');
            string folder = lastSlash > 0 ? trimmed[..lastSlash] : "\\";
            string name = lastSlash >= 0 ? trimmed[(lastSlash + 1)..] : trimmed;

            string xmlPath = Path.Combine(Environment.SystemDirectory, "Tasks", trimmed.TrimStart('\\'));
            string xmlHash = string.Empty;
            string command = string.Empty;
            string args = string.Empty;
            string author = string.Empty;
            if (File.Exists(xmlPath))
            {
                try
                {
                    byte[] bytes = File.ReadAllBytes(xmlPath);
                    xmlHash = StoragePaths.ComputeSha256Hex(bytes);
                    ParseTaskXml(Encoding.UTF8.GetString(bytes), out author, out command, out args);
                }
                catch { }
            }

            tasks.Add(new ScheduledTaskRecord
            {
                TaskPath = folder,
                TaskName = name,
                Author = author,
                Command = command,
                Arguments = args,
                XmlSha256 = xmlHash,
                BackingFilePath = xmlPath,
                IsLabArena = false
            });
        }

        foreach (var subName in current.GetSubKeyNames())
        {
            try
            {
                using var sub = current.OpenSubKey(subName, writable: false);
                if (sub is null) continue;
                string nextPath = currentPath == "\\" ? $"\\{subName}" : $"{currentPath}\\{subName}";
                WalkTaskTree(sub, nextPath, tasks);
            }
            catch { }
        }
    }

    private static void CollectLabTasks(StoragePaths paths, LabRegistryArena labArena, List<ScheduledTaskRecord> tasks)
    {
        if (Directory.Exists(paths.ArenaScheduledTasksDir))
        {
            foreach (var xmlFile in Directory.EnumerateFiles(paths.ArenaScheduledTasksDir, "*.xml"))
            {
                try
                {
                    byte[] bytes = File.ReadAllBytes(xmlFile);
                    string xmlText = Encoding.UTF8.GetString(bytes);
                    ParseTaskXml(xmlText, out string author, out string cmd, out string args);

                    tasks.Add(new ScheduledTaskRecord
                    {
                        TaskPath = @"\TimeMachineNG_Lab",
                        TaskName = Path.GetFileNameWithoutExtension(xmlFile),
                        Author = author,
                        State = "Ready",
                        Command = cmd,
                        Arguments = args,
                        RunLevel = xmlText.Contains("HighestAvailable", StringComparison.OrdinalIgnoreCase) ? "HighestAvailable" : "LeastPrivilege",
                        TriggersSummary = xmlText.Contains("LogonTrigger", StringComparison.OrdinalIgnoreCase) ? "AtLogon" : "Timer",
                        XmlSha256 = StoragePaths.ComputeSha256Hex(bytes),
                        RawXmlBase64 = Convert.ToBase64String(bytes),
                        BackingFilePath = xmlFile,
                        IsLabArena = true
                    });
                }
                catch { }
            }
        }
    }

    private static void ParseTaskXml(string xmlText, out string author, out string command, out string arguments)
    {
        author = string.Empty;
        command = string.Empty;
        arguments = string.Empty;
        try
        {
            var doc = XDocument.Parse(xmlText);
            author = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Author")?.Value ?? string.Empty;
            command = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value ?? string.Empty;
            arguments = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value ?? string.Empty;
        }
        catch { }
    }
}
