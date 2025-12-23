// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TimeMachineNG.Core.Internals;

internal static class NativeMethods
{
    public static readonly IntPtr HKEY_CURRENT_USER = new(unchecked((int)0x80000001));
    public static readonly IntPtr HKEY_LOCAL_MACHINE = new(unchecked((int)0x80000002));

    public const int ERROR_SUCCESS = 0;
    public const int ERROR_FILE_NOT_FOUND = 2;
    public const int ERROR_ACCESS_DENIED = 5;
    public const int ERROR_NO_MORE_ITEMS = 259;

    public const int KEY_READ = 0x20019;
    public const int KEY_WRITE = 0x20006;
    public const int KEY_ALL_ACCESS = 0xF003F;

    public const uint REG_OPTION_NON_VOLATILE = 0x00000000;
    public const uint REG_OPTION_VOLATILE = 0x00000001;
    public const int REG_PROCESS_APPKEY = 0x00000001;
    public const uint REG_LATEST_FORMAT = 2;

    public const uint REG_NONE = 0;
    public const uint REG_SZ = 1;
    public const uint REG_EXPAND_SZ = 2;
    public const uint REG_BINARY = 3;
    public const uint REG_DWORD = 4;
    public const uint REG_MULTI_SZ = 7;
    public const uint REG_QWORD = 11;

    public const uint REG_NOTIFY_CHANGE_NAME = 0x00000001;
    public const uint REG_NOTIFY_CHANGE_ATTRIBUTES = 0x00000002;
    public const uint REG_NOTIFY_CHANGE_LAST_SET = 0x00000004;
    public const uint REG_NOTIFY_CHANGE_SECURITY = 0x00000008;

    public const uint GENERIC_READ = 0x80000000;
    public const uint GENERIC_WRITE = 0x40000000;
    public const uint FILE_SHARE_READ = 0x00000001;
    public const uint FILE_SHARE_WRITE = 0x00000002;
    public const uint CREATE_ALWAYS = 2;
    public const uint OPEN_EXISTING = 3;
    public const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;

    public const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
    public const uint TOKEN_QUERY = 0x0008;
    public const uint SE_PRIVILEGE_ENABLED = 0x00000002;

    public const uint CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    // ==================== ktmw32.dll (Kernel Transaction Manager) ====================

    [DllImport("ktmw32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateTransaction(
        IntPtr lpTransactionAttributes,
        IntPtr uow,
        uint createOptions,
        uint isolationLevel,
        uint isolationFlags,
        uint timeout,
        string? description);

    [DllImport("ktmw32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CommitTransaction(SafeFileHandle transactionHandle);

    [DllImport("ktmw32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool RollbackTransaction(SafeFileHandle transactionHandle);

    [DllImport("ktmw32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTransactionId(SafeFileHandle transactionHandle, out Guid transactionId);

    [DllImport("ktmw32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTransactionInformation(
        SafeFileHandle transactionHandle,
        out uint outcome,
        out uint isolationLevel,
        out uint isolationFlags,
        out uint timeout,
        uint bufferLength,
        [Out] char[]? description);

    // ==================== advapi32.dll (Registry & TxR & AppKey Hives) ====================

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegCreateKeyExW(
        IntPtr hKey,
        string lpSubKey,
        int reserved,
        string? lpClass,
        uint dwOptions,
        int samDesired,
        IntPtr lpSecurityAttributes,
        out SafeRegistryHandle phkResult,
        out uint lpdwDisposition);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegOpenKeyExW(
        IntPtr hKey,
        string lpSubKey,
        uint ulOptions,
        int samDesired,
        out SafeRegistryHandle phkResult);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegCreateKeyTransactedW(
        IntPtr hKey,
        string lpSubKey,
        int reserved,
        string? lpClass,
        uint dwOptions,
        int samDesired,
        IntPtr lpSecurityAttributes,
        out SafeRegistryHandle phkResult,
        out uint lpdwDisposition,
        SafeFileHandle hTransaction,
        IntPtr pExtendedParameter);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegOpenKeyTransactedW(
        IntPtr hKey,
        string lpSubKey,
        uint ulOptions,
        int samDesired,
        out SafeRegistryHandle phkResult,
        SafeFileHandle hTransaction,
        IntPtr pExtendedParameter);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegDeleteKeyTransactedW(
        IntPtr hKey,
        string lpSubKey,
        int samDesired,
        uint reserved,
        SafeFileHandle hTransaction,
        IntPtr pExtendedParameter);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegSetValueExW(
        SafeRegistryHandle hKey,
        string? lpValueName,
        int reserved,
        uint dwType,
        byte[] lpData,
        int cbData);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegQueryValueExW(
        SafeRegistryHandle hKey,
        string? lpValueName,
        IntPtr lpReserved,
        out uint lpType,
        byte[]? lpData,
        ref int lpcbData);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegDeleteValueW(SafeRegistryHandle hKey, string? lpValueName);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegDeleteTreeW(SafeRegistryHandle hKey, string? lpSubKey);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegEnumKeyExW(
        SafeRegistryHandle hKey,
        uint dwIndex,
        [Out] char[] lpName,
        ref uint lpcchName,
        IntPtr lpReserved,
        IntPtr lpClass,
        IntPtr lpcchClass,
        IntPtr lpftLastWriteTime);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegEnumValueW(
        SafeRegistryHandle hKey,
        uint dwIndex,
        [Out] char[] lpValueName,
        ref uint lpcchValueName,
        IntPtr lpReserved,
        out uint lpType,
        byte[]? lpData,
        ref uint lpcbData);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegLoadAppKeyW(
        string lpFile,
        out SafeRegistryHandle phkResult,
        int samDesired,
        int dwOptions,
        int reserved);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegSaveKeyExW(
        SafeRegistryHandle hKey,
        string lpFile,
        IntPtr lpSecurityAttributes,
        uint flags);

    [DllImport("advapi32.dll")]
    public static extern int RegFlushKey(SafeRegistryHandle hKey);

    [DllImport("advapi32.dll")]
    public static extern int RegNotifyChangeKeyValue(
        SafeRegistryHandle hKey,
        [MarshalAs(UnmanagedType.Bool)] bool bWatchSubtree,
        uint dwNotifyFilter,
        SafeWaitHandle hEvent,
        [MarshalAs(UnmanagedType.Bool)] bool fAsynchronous);

    // ==================== Privileges & Processes ====================

    [StructLayout(LayoutKind.Sequential)]
    public struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out SafeFileHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LookupPrivilegeValueW(string? lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AdjustTokenPrivileges(
        SafeFileHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES newState,
        int bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    // ==================== kernel32.dll (TxF & Direct File I/O) ====================

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateFileTransactedW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile,
        SafeFileHandle hTransaction,
        IntPtr pusMiniVersion,
        IntPtr lpExtendedParameter);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeleteFileTransactedW(string lpFileName, SafeFileHandle hTransaction);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    // ==================== crypt32.dll (Windows DPAPI) ====================

    [StructLayout(LayoutKind.Sequential)]
    public struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr LocalFree(IntPtr hMem);
}
