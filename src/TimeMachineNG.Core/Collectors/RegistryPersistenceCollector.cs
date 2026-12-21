// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Microsoft.Win32;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Collectors;

public static class RegistryPersistenceCollector
{
    private static readonly (RegistryHive Hive, string RootName, string SubKey, string Category)[] LiveTargets =
    [
        (RegistryHive.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run", "Run"),
        (RegistryHive.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Run"),
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Run"),
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
        (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Winlogon"),
        (RegistryHive.LocalMachine, "HKLM", @"SYSTEM\CurrentControlSet\Control\Session Manager", "SessionManager"),
        (RegistryHive.CurrentUser, "HKCU", @"Software\Classes\ms-settings\Shell\Open\Command", "UacBypass"),
        (RegistryHive.CurrentUser, "HKCU", @"Software\Classes\mscfile\Shell\Open\Command", "UacBypass"),
        (RegistryHive.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "Proxy")
    ];

    public static List<RegistryEntryRecord> Collect(SnapshotScopeMode scope, LabRegistryArena labArena)
    {
        var entries = new List<RegistryEntryRecord>();

        if (scope is SnapshotScopeMode.LiveSystem or SnapshotScopeMode.Hybrid)
        {
            foreach (var target in LiveTargets)
            {
                ReadRegistryKeyValues(target.Hive, target.RootName, target.SubKey, target.Category, entries);
            }

            // IFEO Debugger / GlobalFlag scan
            CollectIfeoEntries(entries);
        }

        if (scope is SnapshotScopeMode.LabArena or SnapshotScopeMode.Hybrid)
        {
            entries.AddRange(labArena.ReadAllEntries());
        }

        return entries;
    }

    private static void ReadRegistryKeyValues(
        RegistryHive hive,
        string rootName,
        string subKeyPath,
        string category,
        List<RegistryEntryRecord> entries)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (key is null) return;

            foreach (var valName in key.GetValueNames())
            {
                try
                {
                    var kind = key.GetValueKind(valName);
                    var rawObj = key.GetValue(valName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    var (mappedKind, rawBytes, display) = ConvertManagedValue(kind, rawObj);

                    string effectiveName = string.IsNullOrEmpty(valName) ? "(Default)" : valName;
                    entries.Add(new RegistryEntryRecord
                    {
                        HiveAndPath = $"{rootName}\\{subKeyPath}",
                        ValueName = effectiveName,
                        ValueKind = mappedKind,
                        RawValueBase64 = Convert.ToBase64String(rawBytes),
                        DisplayValue = display,
                        Category = category,
                        IsLabArena = false,
                        Sha256 = StoragePaths.ComputeSha256Hex(rawBytes)
                    });
                }
                catch
                {
                    // Skip unreadable value
                }
            }
        }
        catch
        {
            // Key does not exist or access denied
        }
    }

    private static void CollectIfeoEntries(List<RegistryEntryRecord> entries)
    {
        const string ifeoPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var ifeo = hklm.OpenSubKey(ifeoPath, writable: false);
            if (ifeo is null) return;

            foreach (var subName in ifeo.GetSubKeyNames())
            {
                try
                {
                    using var sub = ifeo.OpenSubKey(subName, writable: false);
                    if (sub is null) continue;

                    foreach (var interesting in new[] { "Debugger", "GlobalFlag", "VerifierDlls" })
                    {
                        var val = sub.GetValue(interesting, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                        if (val is null) continue;
                        var kind = sub.GetValueKind(interesting);
                        var (mappedKind, rawBytes, display) = ConvertManagedValue(kind, val);
                        entries.Add(new RegistryEntryRecord
                        {
                            HiveAndPath = $"HKLM\\{ifeoPath}\\{subName}",
                            ValueName = interesting,
                            ValueKind = mappedKind,
                            RawValueBase64 = Convert.ToBase64String(rawBytes),
                            DisplayValue = display,
                            Category = "IFEO",
                            IsLabArena = false,
                            Sha256 = StoragePaths.ComputeSha256Hex(rawBytes)
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    private static (RegistryValueType Kind, byte[] RawBytes, string Display) ConvertManagedValue(RegistryValueKind kind, object? value)
    {
        if (value is null) return (RegistryValueType.None, Array.Empty<byte>(), string.Empty);

        switch (kind)
        {
            case RegistryValueKind.String:
            {
                var s = value.ToString() ?? string.Empty;
                return (RegistryValueType.String, Encoding.Unicode.GetBytes(s + '\0'), s);
            }
            case RegistryValueKind.ExpandString:
            {
                var s = value.ToString() ?? string.Empty;
                return (RegistryValueType.ExpandString, Encoding.Unicode.GetBytes(s + '\0'), s);
            }
            case RegistryValueKind.DWord:
            {
                int v = Convert.ToInt32(value, CultureInfo.InvariantCulture);
                var b = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(b, v);
                return (RegistryValueType.DWord, b, v.ToString(CultureInfo.InvariantCulture));
            }
            case RegistryValueKind.QWord:
            {
                long v = Convert.ToInt64(value, CultureInfo.InvariantCulture);
                var b = new byte[8];
                BinaryPrimitives.WriteInt64LittleEndian(b, v);
                return (RegistryValueType.QWord, b, v.ToString(CultureInfo.InvariantCulture));
            }
            case RegistryValueKind.MultiString when value is string[] arr:
            {
                string joined = string.Join('\0', arr) + "\0\0";
                return (RegistryValueType.MultiString, Encoding.Unicode.GetBytes(joined), string.Join(" | ", arr));
            }
            case RegistryValueKind.Binary when value is byte[] bytes:
            {
                return (RegistryValueType.Binary, bytes, Convert.ToHexString(bytes));
            }
            default:
            {
                var s = value.ToString() ?? string.Empty;
                return (RegistryValueType.String, Encoding.Unicode.GetBytes(s + '\0'), s);
            }
        }
    }
}
