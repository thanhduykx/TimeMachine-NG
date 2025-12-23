// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace TimeMachineNG.Core.Internals;

public sealed record VssShadowCopyInfo
{
    public required string ShadowCopyId { get; init; }
    public required string ShadowCopyVolumeDevicePath { get; init; }
    public string OriginalVolume { get; init; } = string.Empty;
    public string CreationTimeRaw { get; init; } = string.Empty;
}

public sealed record PrivilegeDiagnostics
{
    public bool IsElevatedAdministrator { get; init; }
    public bool SeBackupPrivilegeEnabled { get; init; }
    public bool SeRestorePrivilegeEnabled { get; init; }
    public bool UwfManagerAvailable { get; init; }
    public string UwfManagerPath { get; init; } = string.Empty;
}

public sealed record VssQueryResult
{
    public bool Success { get; init; }
    public string DiagnosticMessage { get; init; } = string.Empty;
    public List<VssShadowCopyInfo> Shadows { get; init; } = new();
}

/// <summary>
/// Inspects Windows Volume Shadow Copy Service (VSS), token privileges (SeBackup/SeRestore),
/// Unified Write Filter (uwfmgr.exe), and reads locked files via \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN.
/// </summary>
public static class VssSnapshotBridge
{
    public static PrivilegeDiagnostics InspectPrivilegesAndUwf()
    {
        bool isAdmin = false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { }

        bool backupOk = TryEnablePrivilege("SeBackupPrivilege");
        bool restoreOk = TryEnablePrivilege("SeRestorePrivilege");
        string uwfPath = Path.Combine(Environment.SystemDirectory, "uwfmgr.exe");

        return new PrivilegeDiagnostics
        {
            IsElevatedAdministrator = isAdmin,
            SeBackupPrivilegeEnabled = backupOk,
            SeRestorePrivilegeEnabled = restoreOk,
            UwfManagerAvailable = File.Exists(uwfPath),
            UwfManagerPath = uwfPath
        };
    }

    public static bool TryEnablePrivilege(string privilegeName)
    {
        try
        {
            if (!NativeMethods.OpenProcessToken(
                    Process.GetCurrentProcess().Handle,
                    NativeMethods.TOKEN_ADJUST_PRIVILEGES | NativeMethods.TOKEN_QUERY,
                    out var tokenHandle))
            {
                return false;
            }

            using (tokenHandle)
            {
                if (!NativeMethods.LookupPrivilegeValueW(null, privilegeName, out var luid))
                    return false;

                var tp = new NativeMethods.TOKEN_PRIVILEGES
                {
                    PrivilegeCount = 1,
                    Luid = luid,
                    Attributes = NativeMethods.SE_PRIVILEGE_ENABLED
                };

                if (!NativeMethods.AdjustTokenPrivileges(tokenHandle, false, ref tp, Marshal.SizeOf<NativeMethods.TOKEN_PRIVILEGES>(), IntPtr.Zero, IntPtr.Zero))
                    return false;

                return Marshal.GetLastWin32Error() == NativeMethods.ERROR_SUCCESS;
            }
        }
        catch
        {
            return false;
        }
    }

    public static VssQueryResult ListShadowCopies()
    {
        try
        {
            var psi = new ProcessStartInfo("vssadmin.exe", "list shadows")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return new VssQueryResult { Success = false, DiagnosticMessage = "Could not launch vssadmin.exe." };
            }

            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(5000);

            if (proc.ExitCode != 0)
            {
                string msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
                return new VssQueryResult
                {
                    Success = false,
                    DiagnosticMessage = $"vssadmin exited ({proc.ExitCode}): {msg} (Run as Administrator for full VSS control)."
                };
            }

            var shadows = ParseVssAdminOutput(stdout);
            return new VssQueryResult
            {
                Success = true,
                DiagnosticMessage = shadows.Count == 0 ? "No VSS shadow copies present on volume." : $"Found {shadows.Count} VSS shadow copy(s).",
                Shadows = shadows
            };
        }
        catch (Exception ex)
        {
            return new VssQueryResult { Success = false, DiagnosticMessage = $"VSS query unavailable: {ex.Message}" };
        }
    }

    public static byte[]? TryReadFileFromShadowCopy(string shadowVolumeDevicePath, string relativeWindowsPath)
    {
        string trimmedBase = shadowVolumeDevicePath.TrimEnd('\\');
        string trimmedRel = relativeWindowsPath.TrimStart('\\');
        string fullGlobalRoot = $"{trimmedBase}\\{trimmedRel}";

        using var handle = NativeMethods.CreateFileW(
            fullGlobalRoot,
            NativeMethods.GENERIC_READ,
            NativeMethods.FILE_SHARE_READ | NativeMethods.FILE_SHARE_WRITE,
            IntPtr.Zero,
            NativeMethods.OPEN_EXISTING,
            NativeMethods.FILE_ATTRIBUTE_NORMAL,
            IntPtr.Zero);

        if (handle.IsInvalid) return null;
        using var fs = new FileStream(handle, FileAccess.Read, 4096, false);
        using var ms = new MemoryStream();
        fs.CopyTo(ms);
        return ms.ToArray();
    }

    private static List<VssShadowCopyInfo> ParseVssAdminOutput(string stdout)
    {
        var list = new List<VssShadowCopyInfo>();
        string? currentId = null;
        string? currentOrig = null;
        string? currentVol = null;
        string? currentTime = null;

        foreach (var rawLine in stdout.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("Shadow Copy ID:", StringComparison.OrdinalIgnoreCase))
            {
                if (currentId is not null && currentVol is not null)
                {
                    list.Add(new VssShadowCopyInfo
                    {
                        ShadowCopyId = currentId,
                        ShadowCopyVolumeDevicePath = currentVol,
                        OriginalVolume = currentOrig ?? string.Empty,
                        CreationTimeRaw = currentTime ?? string.Empty
                    });
                }
                currentId = line.Split(':', 2)[1].Trim();
                currentOrig = null;
                currentVol = null;
                currentTime = null;
            }
            else if (line.Contains("creation time:", StringComparison.OrdinalIgnoreCase))
            {
                currentTime = line.Split(':', 2)[1].Trim();
            }
            else if (line.StartsWith("Original Volume:", StringComparison.OrdinalIgnoreCase))
            {
                currentOrig = line.Split(':', 2)[1].Trim();
            }
            else if (line.StartsWith("Shadow Copy Volume:", StringComparison.OrdinalIgnoreCase))
            {
                currentVol = line.Split(':', 2)[1].Trim();
            }
        }

        if (currentId is not null && currentVol is not null)
        {
            list.Add(new VssShadowCopyInfo
            {
                ShadowCopyId = currentId,
                ShadowCopyVolumeDevicePath = currentVol,
                OriginalVolume = currentOrig ?? string.Empty,
                CreationTimeRaw = currentTime ?? string.Empty
            });
        }

        return list;
    }
}
