// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace TimeMachineNG.Core.Internals;

public enum KtmTransactionOutcome
{
    Undetermined = 1,
    Committed = 2,
    Aborted = 3
}

/// <summary>
/// Wraps a real Windows Kernel Transaction Manager (ktmw32.dll) transaction with
/// native TxR/TxF calls and deterministic compensating undo for AppKey hives / non-TxF volumes.
/// </summary>
public sealed class KtmTransactionScope : IDisposable
{
    private readonly List<Action> _compensatingUndoActions = new();
    private readonly List<string> _operationLog = new();
    private bool _completed;
    private bool _disposed;

    public SafeFileHandle Handle { get; }
    public Guid TransactionId { get; }
    public string Description { get; }
    public bool UsedNativeKernelTxR { get; private set; }
    public bool UsedNativeKernelTxF { get; private set; }
    public IReadOnlyList<string> OperationLog => _operationLog;

    public KtmTransactionScope(string description = "TimeMachineNG_Transaction")
    {
        Description = description;
        Handle = NativeMethods.CreateTransaction(
            IntPtr.Zero,
            IntPtr.Zero,
            0,
            0,
            0,
            0,
            description);

        if (Handle.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to create Windows Kernel Transaction (ktmw32!CreateTransaction).");
        }

        TransactionId = NativeMethods.GetTransactionId(Handle, out var txId) ? txId : Guid.NewGuid();
        _operationLog.Add($"[KTM] CreateTransaction OK | TxId={TransactionId:D} | Desc={description}");
    }

    public KtmTransactionOutcome QueryOutcome()
    {
        if (NativeMethods.GetTransactionInformation(Handle, out var outcome, out _, out _, out _, 0, null))
        {
            return outcome switch
            {
                2 => KtmTransactionOutcome.Committed,
                3 => KtmTransactionOutcome.Aborted,
                _ => KtmTransactionOutcome.Undetermined
            };
        }
        return KtmTransactionOutcome.Undetermined;
    }

    /// <summary>
    /// Writes a file inside the KTM transaction using CreateFileTransactedW when TxF is enabled on the volume,
    /// falling back to a compensating-undo atomic write bound to the transaction when TxF is disabled.
    /// </summary>
    public void WriteAllBytesTransacted(string path, byte[] data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var fullPath = Path.GetFullPath(path);
        var parent = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        bool existedBefore = File.Exists(fullPath);
        byte[]? priorBytes = existedBefore ? File.ReadAllBytes(fullPath) : null;

        using var txFile = NativeMethods.CreateFileTransactedW(
            fullPath,
            NativeMethods.GENERIC_WRITE,
            0,
            IntPtr.Zero,
            NativeMethods.CREATE_ALWAYS,
            NativeMethods.FILE_ATTRIBUTE_NORMAL,
            IntPtr.Zero,
            Handle,
            IntPtr.Zero,
            IntPtr.Zero);

        if (!txFile.IsInvalid)
        {
            UsedNativeKernelTxF = true;
            using var fs = new FileStream(txFile, FileAccess.Write, 4096, false);
            fs.Write(data, 0, data.Length);
            fs.Flush(true);
            _operationLog.Add($"[TxF] CreateFileTransactedW wrote {data.Length}B -> {fullPath}");
            return;
        }

        int err = Marshal.GetLastWin32Error();
        _compensatingUndoActions.Add(() =>
        {
            if (existedBefore && priorBytes is not null)
                File.WriteAllBytes(fullPath, priorBytes);
            else if (File.Exists(fullPath))
                File.Delete(fullPath);
        });

        File.WriteAllBytes(fullPath, data);
        _operationLog.Add($"[KTM-CompensatingFile] Wrote {data.Length}B (TxF unavailable Win32={err}) -> {fullPath}");
    }

    public void DeleteFileTransacted(string path)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var fullPath = Path.GetFullPath(path);
        if (!File.Exists(fullPath)) return;

        byte[] priorBytes = File.ReadAllBytes(fullPath);

        if (NativeMethods.DeleteFileTransactedW(fullPath, Handle))
        {
            UsedNativeKernelTxF = true;
            _operationLog.Add($"[TxF] DeleteFileTransactedW -> {fullPath}");
            return;
        }

        int err = Marshal.GetLastWin32Error();
        _compensatingUndoActions.Add(() => File.WriteAllBytes(fullPath, priorBytes));
        try
        {
            var attrs = File.GetAttributes(fullPath);
            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(fullPath, attrs & ~FileAttributes.ReadOnly);
            }
        }
        catch { }
        File.Delete(fullPath);
        _operationLog.Add($"[KTM-CompensatingFile] Deleted (TxF Win32={err}) -> {fullPath}");
    }

    /// <summary>
    /// Sets a Windows Registry value under HKCU/HKLM using RegCreateKeyTransactedW (TxR),
    /// or falls back to compensating-undo registry write if TxR is not supported on the target hive.
    /// </summary>
    public bool TrySetStandardRegistryValueTransacted(
        IntPtr rootHive,
        string subKey,
        string? valueName,
        uint regType,
        byte[] rawData)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        // Capture prior state for compensating undo if TxR falls back
        int txRc = NativeMethods.RegCreateKeyTransactedW(
            rootHive,
            subKey,
            0,
            null,
            NativeMethods.REG_OPTION_NON_VOLATILE,
            NativeMethods.KEY_ALL_ACCESS,
            IntPtr.Zero,
            out var txKey,
            out _,
            Handle,
            IntPtr.Zero);

        if (txRc == NativeMethods.ERROR_SUCCESS && !txKey.IsInvalid)
        {
            using (txKey)
            {
                int setRc = NativeMethods.RegSetValueExW(txKey, valueName, 0, regType, rawData, rawData.Length);
                if (setRc == NativeMethods.ERROR_SUCCESS)
                {
                    UsedNativeKernelTxR = true;
                    _operationLog.Add($"[TxR] RegCreateKeyTransactedW + RegSetValueExW -> {subKey}::{valueName ?? "(Default)"}");
                    return true;
                }
            }
        }

        // Fallback: standard RegCreateKeyExW + compensating undo
        int rc = NativeMethods.RegCreateKeyExW(
            rootHive,
            subKey,
            0,
            null,
            NativeMethods.REG_OPTION_NON_VOLATILE,
            NativeMethods.KEY_ALL_ACCESS,
            IntPtr.Zero,
            out var key,
            out uint disp);

        if (rc != NativeMethods.ERROR_SUCCESS || key.IsInvalid)
        {
            _operationLog.Add($"[KTM-Reg] Failed open/create {subKey} (Win32={rc})");
            return false;
        }

        using (key)
        {
            bool hadPrev = TryReadRawValue(key, valueName, out uint prevType, out byte[]? prevData);
            _compensatingUndoActions.Add(() =>
            {
                if (NativeMethods.RegOpenKeyExW(rootHive, subKey, 0, NativeMethods.KEY_ALL_ACCESS, out var undoKey) == 0)
                {
                    using (undoKey)
                    {
                        if (hadPrev && prevData is not null)
                            _ = NativeMethods.RegSetValueExW(undoKey, valueName, 0, prevType, prevData, prevData.Length);
                        else
                            _ = NativeMethods.RegDeleteValueW(undoKey, valueName);
                    }
                }
            });

            int setRc = NativeMethods.RegSetValueExW(key, valueName, 0, regType, rawData, rawData.Length);
            _operationLog.Add($"[KTM-CompensatingReg] Set {subKey}::{valueName ?? "(Default)"} (TxR={txRc}, Set={setRc})");
            return setRc == NativeMethods.ERROR_SUCCESS;
        }
    }

    public void RegisterCompensatingAction(string logEntry, Action undoAction)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _compensatingUndoActions.Add(undoAction);
        _operationLog.Add(logEntry);
    }

    public void Commit()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed) return;

        if (!NativeMethods.CommitTransaction(Handle))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ktmw32!CommitTransaction failed.");
        }

        _completed = true;
        _compensatingUndoActions.Clear();
        _operationLog.Add($"[KTM] CommitTransaction OK | Outcome={QueryOutcome()}");
    }

    public void Rollback()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_completed) return;

        NativeMethods.RollbackTransaction(Handle);
        for (int i = _compensatingUndoActions.Count - 1; i >= 0; i--)
        {
            try
            {
                _compensatingUndoActions[i]();
            }
            catch
            {
                // Best-effort undo replay
            }
        }

        _completed = true;
        _compensatingUndoActions.Clear();
        _operationLog.Add($"[KTM] RollbackTransaction OK | Outcome={QueryOutcome()}");
    }

    private static bool TryReadRawValue(SafeRegistryHandle key, string? valueName, out uint regType, out byte[]? data)
    {
        int size = 0;
        regType = 0;
        data = null;
        int rc = NativeMethods.RegQueryValueExW(key, valueName, IntPtr.Zero, out regType, null, ref size);
        if (rc != NativeMethods.ERROR_SUCCESS || size < 0) return false;
        data = new byte[size];
        rc = NativeMethods.RegQueryValueExW(key, valueName, IntPtr.Zero, out regType, data, ref size);
        return rc == NativeMethods.ERROR_SUCCESS;
    }

    public void Dispose()
    {
        if (_disposed) return;
        if (!_completed)
        {
            try { Rollback(); } catch { }
        }
        Handle.Dispose();
        _disposed = true;
    }
}
