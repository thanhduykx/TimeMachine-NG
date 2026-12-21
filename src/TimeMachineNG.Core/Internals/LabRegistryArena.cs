// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Microsoft.Win32.SafeHandles;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Internals;

/// <summary>
/// Manages the dual real-registry Lab Arena:
/// 1) Real NT Kernel Application Hive (LabHive.hiv via advapi32!RegLoadAppKeyW) inside DataRoot\Arena.
/// 2) Mirror into HKCU\Software\TimeMachineNG\LabArena when HKCU writes are permitted.
/// Also manages the REG_OPTION_VOLATILE kernel RAM canary for Deep Freeze reboot detection.
/// </summary>
public sealed class LabRegistryArena : IDisposable
{
    public const string HkcuLabRootSubKey = @"Software\TimeMachineNG\LabArena";
    public const string HkcuVolatileCanarySubKey = @"Software\TimeMachineNG\VolatileFreezeCanary";

    private readonly StoragePaths _paths;
    private readonly object _sync = new();
    private SafeRegistryHandle? _appHiveHandle;
    private bool? _hkcuWritable;

    public bool IsHkcuMirrorWritable => _hkcuWritable ??= ProbeHkcuWritable();
    public string LabHivePath => _paths.ArenaLabHiveFile;

    public LabRegistryArena(StoragePaths paths)
    {
        _paths = paths;
        EnsureInitialized();
    }

    public void EnsureInitialized()
    {
        lock (_sync)
        {
            var root = GetOrOpenAppHiveRootLocked();
            foreach (var sub in new[]
            {
                @"Software\Microsoft\Windows\CurrentVersion\Run",
                @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
                @"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                @"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                @"Software\Classes\ms-settings\Shell\Open\Command",
                @"SYSTEM\CurrentControlSet\Services",
                @"Schedule\Tasks"
            })
            {
                using var child = CreateSubKey(root, sub);
            }
            _ = NativeMethods.RegFlushKey(root);
        }
    }

    /// <summary>
    /// Flushes and closes the AppKey HKEY so LabHive.hiv can be read safely on disk,
    /// parses its regf/hbin binary header, and optionally returns raw bytes.
    /// </summary>
    public (RegfHeaderInfo Info, byte[] RawBytes) ExportAndInspectLabHive()
    {
        lock (_sync)
        {
            FlushAndReleaseHandleLocked();
            if (!File.Exists(_paths.ArenaLabHiveFile))
            {
                GetOrOpenAppHiveRootLocked();
                FlushAndReleaseHandleLocked();
            }

            byte[] raw = File.ReadAllBytes(_paths.ArenaLabHiveFile);
            var info = HiveBinaryInspector.ParseBytes(_paths.ArenaLabHiveFile, raw);
            return (info, raw);
        }
    }

    /// <summary>
    /// Restores LabHive.hiv from a signed snapshot byte blob (inside a rollback).
    /// </summary>
    public void ReplaceLabHiveBytes(byte[] rawHiveBytes)
    {
        lock (_sync)
        {
            FlushAndReleaseHandleLocked();
            File.WriteAllBytes(_paths.ArenaLabHiveFile, rawHiveBytes);
        }
    }

    public void SetValue(string relativeSubKey, string? valueName, RegistryValueType valueType, byte[] rawData)
    {
        lock (_sync)
        {
            var root = GetOrOpenAppHiveRootLocked();
            using var sub = CreateSubKey(root, relativeSubKey);
            if (sub is not null)
            {
                _ = NativeMethods.RegSetValueExW(sub, valueName, 0, ToWin32RegType(valueType), rawData, rawData.Length);
                _ = NativeMethods.RegFlushKey(sub);
            }
            _ = NativeMethods.RegFlushKey(root);

            if (IsHkcuMirrorWritable)
            {
                var hkcuPath = $"{HkcuLabRootSubKey}\\{relativeSubKey}";
                if (NativeMethods.RegCreateKeyExW(
                        NativeMethods.HKEY_CURRENT_USER,
                        hkcuPath,
                        0,
                        null,
                        NativeMethods.REG_OPTION_NON_VOLATILE,
                        NativeMethods.KEY_ALL_ACCESS,
                        IntPtr.Zero,
                        out var hkcuKey,
                        out _) == NativeMethods.ERROR_SUCCESS)
                {
                    using (hkcuKey)
                    {
                        _ = NativeMethods.RegSetValueExW(hkcuKey, valueName, 0, ToWin32RegType(valueType), rawData, rawData.Length);
                    }
                }
            }
        }
    }

    public void SetStringValue(string relativeSubKey, string? valueName, string value, bool expand = false)
    {
        var bytes = Encoding.Unicode.GetBytes(value + '\0');
        SetValue(relativeSubKey, valueName, expand ? RegistryValueType.ExpandString : RegistryValueType.String, bytes);
    }

    public void SetDwordValue(string relativeSubKey, string? valueName, int value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(bytes, value);
        SetValue(relativeSubKey, valueName, RegistryValueType.DWord, bytes);
    }

    public void DeleteValue(string relativeSubKey, string? valueName)
    {
        lock (_sync)
        {
            var root = GetOrOpenAppHiveRootLocked();
            if (NativeMethods.RegOpenKeyExW(root.DangerousGetHandle(), relativeSubKey, 0, NativeMethods.KEY_ALL_ACCESS, out var sub) == NativeMethods.ERROR_SUCCESS)
            {
                using (sub)
                {
                    _ = NativeMethods.RegDeleteValueW(sub, valueName);
                    _ = NativeMethods.RegFlushKey(sub);
                }
            }
            _ = NativeMethods.RegFlushKey(root);

            if (IsHkcuMirrorWritable)
            {
                var hkcuPath = $"{HkcuLabRootSubKey}\\{relativeSubKey}";
                if (NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_CURRENT_USER, hkcuPath, 0, NativeMethods.KEY_ALL_ACCESS, out var hkcuKey) == NativeMethods.ERROR_SUCCESS)
                {
                    using (hkcuKey)
                    {
                        _ = NativeMethods.RegDeleteValueW(hkcuKey, valueName);
                    }
                }
            }
        }
    }

    public void DeleteKeyTree(string relativeSubKey)
    {
        lock (_sync)
        {
            var root = GetOrOpenAppHiveRootLocked();
            _ = NativeMethods.RegDeleteTreeW(root, relativeSubKey);
            _ = NativeMethods.RegFlushKey(root);

            if (IsHkcuMirrorWritable)
            {
                if (NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_CURRENT_USER, HkcuLabRootSubKey, 0, NativeMethods.KEY_ALL_ACCESS, out var hkcuRoot) == NativeMethods.ERROR_SUCCESS)
                {
                    using (hkcuRoot)
                    {
                        _ = NativeMethods.RegDeleteTreeW(hkcuRoot, relativeSubKey);
                    }
                }
            }
        }
    }

    public List<RegistryEntryRecord> ReadAllEntries()
    {
        var results = new List<RegistryEntryRecord>();
        lock (_sync)
        {
            var root = GetOrOpenAppHiveRootLocked();
            EnumerateRecursive(root, string.Empty, results);
        }
        return results;
    }

    public List<(string KeyName, Dictionary<string, (RegistryValueType Type, byte[] Data, string Display)> Values)> ReadDirectSubKeys(string relativeParent)
    {
        var list = new List<(string, Dictionary<string, (RegistryValueType, byte[], string)>)>();
        lock (_sync)
        {
            var root = GetOrOpenAppHiveRootLocked();
            if (NativeMethods.RegOpenKeyExW(root.DangerousGetHandle(), relativeParent, 0, NativeMethods.KEY_READ, out var parentKey) != NativeMethods.ERROR_SUCCESS)
            {
                return list;
            }

            using (parentKey)
            {
                uint idx = 0;
                var nameBuf = new char[256];
                while (true)
                {
                    uint nameLen = (uint)nameBuf.Length;
                    int rc = NativeMethods.RegEnumKeyExW(parentKey, idx++, nameBuf, ref nameLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                    if (rc != NativeMethods.ERROR_SUCCESS) break;

                    string childName = new(nameBuf, 0, (int)nameLen);
                    if (NativeMethods.RegOpenKeyExW(parentKey.DangerousGetHandle(), childName, 0, NativeMethods.KEY_READ, out var childKey) == NativeMethods.ERROR_SUCCESS)
                    {
                        using (childKey)
                        {
                            var vals = ReadValuesOfKey(childKey);
                            list.Add((childName, vals));
                        }
                    }
                }
            }
        }
        return list;
    }

    /// <summary>
    /// Creates a real Windows Kernel REG_OPTION_VOLATILE registry key in paged pool RAM.
    /// Returns true if the kernel volatile key was created in HKCU, false if HKCU is sandbox-restricted.
    /// </summary>
    [SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Part of LabRegistryArena instance API.")]
    public bool TryCreateVolatileCanary(string sessionId)
    {
        int rc = NativeMethods.RegCreateKeyExW(
            NativeMethods.HKEY_CURRENT_USER,
            HkcuVolatileCanarySubKey,
            0,
            null,
            NativeMethods.REG_OPTION_VOLATILE,
            NativeMethods.KEY_ALL_ACCESS,
            IntPtr.Zero,
            out var key,
            out _);

        if (rc != NativeMethods.ERROR_SUCCESS || key.IsInvalid)
        {
            return false;
        }

        using (key)
        {
            var data = Encoding.Unicode.GetBytes(sessionId + '\0');
            return NativeMethods.RegSetValueExW(key, "SessionId", 0, NativeMethods.REG_SZ, data, data.Length) == NativeMethods.ERROR_SUCCESS;
        }
    }

    [SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Part of LabRegistryArena instance API.")]
    public bool TryCheckVolatileCanaryExists(string expectedSessionId)
    {
        int rc = NativeMethods.RegOpenKeyExW(
            NativeMethods.HKEY_CURRENT_USER,
            HkcuVolatileCanarySubKey,
            0,
            NativeMethods.KEY_READ,
            out var key);

        if (rc != NativeMethods.ERROR_SUCCESS || key.IsInvalid) return false;
        using (key)
        {
            int size = 0;
            if (NativeMethods.RegQueryValueExW(key, "SessionId", IntPtr.Zero, out _, null, ref size) != NativeMethods.ERROR_SUCCESS || size <= 0)
                return false;
            var buf = new byte[size];
            if (NativeMethods.RegQueryValueExW(key, "SessionId", IntPtr.Zero, out _, buf, ref size) != NativeMethods.ERROR_SUCCESS)
                return false;
            string actual = Encoding.Unicode.GetString(buf).TrimEnd('\0');
            return string.Equals(actual, expectedSessionId, StringComparison.Ordinal);
        }
    }

    [SuppressMessage("Performance", "CA1822:Mark members as static", Justification = "Part of LabRegistryArena instance API.")]
    public void DeleteVolatileCanary()
    {
        if (NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_CURRENT_USER, @"Software\TimeMachineNG", 0, NativeMethods.KEY_ALL_ACCESS, out var parent) == NativeMethods.ERROR_SUCCESS)
        {
            using (parent)
            {
                _ = NativeMethods.RegDeleteTreeW(parent, "VolatileFreezeCanary");
            }
        }
    }

    public SafeRegistryHandle GetOrOpenWatcherHandleForAppHive()
    {
        lock (_sync)
        {
            return GetOrOpenAppHiveRootLocked();
        }
    }

    private SafeRegistryHandle GetOrOpenAppHiveRootLocked()
    {
        if (_appHiveHandle is not null && !_appHiveHandle.IsInvalid && !_appHiveHandle.IsClosed)
        {
            return _appHiveHandle;
        }

        int rc = 0;
        SafeRegistryHandle handle = new();
        for (int attempt = 0; attempt < 5; attempt++)
        {
            rc = NativeMethods.RegLoadAppKeyW(
                _paths.ArenaLabHiveFile,
                out handle,
                NativeMethods.KEY_ALL_ACCESS,
                NativeMethods.REG_PROCESS_APPKEY,
                0);
            if (rc == NativeMethods.ERROR_SUCCESS && !handle.IsInvalid)
            {
                _appHiveHandle = handle;
                return handle;
            }
            handle.Dispose();
            if (rc == 32) Thread.Sleep(25);
        }

        throw new InvalidOperationException($"RegLoadAppKeyW failed on '{_paths.ArenaLabHiveFile}' with Win32 error {rc}");
    }

    private void FlushAndReleaseHandleLocked()
    {
        if (_appHiveHandle is not null && !_appHiveHandle.IsInvalid && !_appHiveHandle.IsClosed)
        {
            _ = NativeMethods.RegFlushKey(_appHiveHandle);
            _appHiveHandle.Dispose();
        }
        _appHiveHandle = null;
    }

    private static SafeRegistryHandle? CreateSubKey(SafeRegistryHandle root, string subKey)
    {
        int rc = NativeMethods.RegCreateKeyExW(
            root.DangerousGetHandle(),
            subKey,
            0,
            null,
            NativeMethods.REG_OPTION_NON_VOLATILE,
            NativeMethods.KEY_ALL_ACCESS,
            IntPtr.Zero,
            out var result,
            out _);
        return rc == NativeMethods.ERROR_SUCCESS ? result : null;
    }

    private static void EnumerateRecursive(SafeRegistryHandle key, string currentPath, List<RegistryEntryRecord> output)
    {
        if (!string.IsNullOrEmpty(currentPath))
        {
            var values = ReadValuesOfKey(key);
            foreach (var kv in values)
            {
                string hivePath = $"LABHIVE\\{currentPath}";
                output.Add(new RegistryEntryRecord
                {
                    HiveAndPath = hivePath,
                    ValueName = kv.Key,
                    ValueKind = kv.Value.Type,
                    RawValueBase64 = Convert.ToBase64String(kv.Value.Data),
                    DisplayValue = kv.Value.Display,
                    Category = ClassifyCategory(currentPath),
                    IsLabArena = true,
                    Sha256 = StoragePaths.ComputeSha256Hex(kv.Value.Data)
                });
            }
        }

        uint idx = 0;
        var nameBuf = new char[256];
        while (true)
        {
            uint nameLen = (uint)nameBuf.Length;
            int rc = NativeMethods.RegEnumKeyExW(key, idx++, nameBuf, ref nameLen, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (rc != NativeMethods.ERROR_SUCCESS) break;

            string subName = new(nameBuf, 0, (int)nameLen);
            string nextPath = string.IsNullOrEmpty(currentPath) ? subName : $"{currentPath}\\{subName}";
            if (NativeMethods.RegOpenKeyExW(key.DangerousGetHandle(), subName, 0, NativeMethods.KEY_READ, out var subHandle) == NativeMethods.ERROR_SUCCESS)
            {
                using (subHandle)
                {
                    EnumerateRecursive(subHandle, nextPath, output);
                }
            }
        }
    }

    private static Dictionary<string, (RegistryValueType Type, byte[] Data, string Display)> ReadValuesOfKey(SafeRegistryHandle key)
    {
        var dict = new Dictionary<string, (RegistryValueType, byte[], string)>(StringComparer.OrdinalIgnoreCase);
        uint idx = 0;
        var valName = new char[512];
        while (true)
        {
            uint valNameLen = (uint)valName.Length;
            uint dataSize = 0;
            int rc = NativeMethods.RegEnumValueW(key, idx, valName, ref valNameLen, IntPtr.Zero, out uint regType, null, ref dataSize);
            if (rc == NativeMethods.ERROR_NO_MORE_ITEMS) break;
            if (rc != NativeMethods.ERROR_SUCCESS && rc != 234 /* ERROR_MORE_DATA */)
            {
                idx++;
                continue;
            }

            valNameLen = (uint)valName.Length;
            byte[] data = new byte[dataSize];
            rc = NativeMethods.RegEnumValueW(key, idx, valName, ref valNameLen, IntPtr.Zero, out regType, data, ref dataSize);
            idx++;
            if (rc != NativeMethods.ERROR_SUCCESS) continue;

            if (dataSize != data.Length)
            {
                Array.Resize(ref data, (int)dataSize);
            }

            string effectiveName = valNameLen == 0 ? "(Default)" : new string(valName, 0, (int)valNameLen);
            var kind = FromWin32RegType(regType);
            dict[effectiveName] = (kind, data, FormatDisplayValue(kind, data));
        }
        return dict;
    }

    public static RegistryValueType FromWin32RegType(uint regType) => regType switch
    {
        NativeMethods.REG_SZ => RegistryValueType.String,
        NativeMethods.REG_EXPAND_SZ => RegistryValueType.ExpandString,
        NativeMethods.REG_BINARY => RegistryValueType.Binary,
        NativeMethods.REG_DWORD => RegistryValueType.DWord,
        NativeMethods.REG_MULTI_SZ => RegistryValueType.MultiString,
        NativeMethods.REG_QWORD => RegistryValueType.QWord,
        _ => RegistryValueType.None
    };

    public static uint ToWin32RegType(RegistryValueType type) => type switch
    {
        RegistryValueType.String => NativeMethods.REG_SZ,
        RegistryValueType.ExpandString => NativeMethods.REG_EXPAND_SZ,
        RegistryValueType.Binary => NativeMethods.REG_BINARY,
        RegistryValueType.DWord => NativeMethods.REG_DWORD,
        RegistryValueType.MultiString => NativeMethods.REG_MULTI_SZ,
        RegistryValueType.QWord => NativeMethods.REG_QWORD,
        _ => NativeMethods.REG_NONE
    };

    public static string FormatDisplayValue(RegistryValueType kind, byte[] data)
    {
        if (data.Length == 0) return string.Empty;
        return kind switch
        {
            RegistryValueType.String or RegistryValueType.ExpandString => Encoding.Unicode.GetString(data).TrimEnd('\0'),
            RegistryValueType.DWord when data.Length >= 4 => BinaryPrimitives.ReadInt32LittleEndian(data).ToString(CultureInfo.InvariantCulture),
            RegistryValueType.QWord when data.Length >= 8 => BinaryPrimitives.ReadInt64LittleEndian(data).ToString(CultureInfo.InvariantCulture),
            RegistryValueType.MultiString => string.Join(" | ", Encoding.Unicode.GetString(data).Split('\0', StringSplitOptions.RemoveEmptyEntries)),
            _ => Convert.ToHexString(data)
        };
    }

    private static string ClassifyCategory(string path)
    {
        if (path.Contains("RunOnce", StringComparison.OrdinalIgnoreCase)) return "RunOnce";
        if (path.EndsWith("\\Run", StringComparison.OrdinalIgnoreCase)) return "Run";
        if (path.Contains("Winlogon", StringComparison.OrdinalIgnoreCase)) return "Winlogon";
        if (path.Contains("Image File Execution Options", StringComparison.OrdinalIgnoreCase)) return "IFEO";
        if (path.Contains("ms-settings", StringComparison.OrdinalIgnoreCase)) return "UacBypass";
        if (path.Contains("Internet Settings", StringComparison.OrdinalIgnoreCase)) return "Proxy";
        if (path.Contains("Services", StringComparison.OrdinalIgnoreCase)) return "Services";
        if (path.Contains("Uninstall", StringComparison.OrdinalIgnoreCase)) return "Uninstall";
        if (path.Contains("Schedule", StringComparison.OrdinalIgnoreCase)) return "Schedule";
        return "LabPersistence";
    }

    private static bool ProbeHkcuWritable()
    {
        try
        {
            int rc = NativeMethods.RegCreateKeyExW(
                NativeMethods.HKEY_CURRENT_USER,
                @"Software\TimeMachineNG\_Probe",
                0,
                null,
                NativeMethods.REG_OPTION_VOLATILE,
                NativeMethods.KEY_ALL_ACCESS,
                IntPtr.Zero,
                out var k,
                out _);
            if (rc == NativeMethods.ERROR_SUCCESS && !k.IsInvalid)
            {
                k.Dispose();
                if (NativeMethods.RegOpenKeyExW(NativeMethods.HKEY_CURRENT_USER, @"Software\TimeMachineNG", 0, NativeMethods.KEY_ALL_ACCESS, out var parent) == 0)
                {
                    using (parent) _ = NativeMethods.RegDeleteTreeW(parent, "_Probe");
                }
                return true;
            }
            return false;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            FlushAndReleaseHandleLocked();
        }
    }
}
