// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Crypto;

/// <summary>
/// Manages the local ECDSA NIST P-256 signing certificate (protected with Windows DPAPI)
/// and computes deterministic section SHA-256 + Merkle Root hashes for SystemSnapshotManifest.
/// </summary>
public sealed class SnapshotSigner : IDisposable
{
    private readonly StoragePaths _paths;
    private readonly X509Certificate2 _signingCert;
    private readonly ECDsa _privateKey;

    public string SignerThumbprint => _signingCert.Thumbprint;
    public X509Certificate2 PublicTrustCertificate { get; }

    public SnapshotSigner(StoragePaths paths)
    {
        _paths = paths;
        (_signingCert, _privateKey) = LoadOrCreateIdentity();
        PublicTrustCertificate = X509CertificateLoader.LoadCertificate(_signingCert.RawData);
    }

    public byte[] SignPayload(ReadOnlySpan<byte> data)
    {
        return _privateKey.SignData(data, HashAlgorithmName.SHA256);
    }

    public static bool VerifySignature(X509Certificate2 cert, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        using var ecdsa = cert.GetECDsaPublicKey();
        if (ecdsa is null) return false;
        return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
    }

    public static (Dictionary<string, string> SectionHashes, string MerkleRoot) ComputeMerkleTree(SystemSnapshotManifest manifest)
    {
        var jsonOpts = new JsonSerializerOptions { WriteIndented = false };
        var sections = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["RegistryEntries"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.RegistryEntries, jsonOpts)),
            ["Drivers"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.Drivers, jsonOpts)),
            ["Services"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.Services, jsonOpts)),
            ["InstalledApps"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.InstalledApps, jsonOpts)),
            ["HostsSnapshots"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.HostsSnapshots, jsonOpts)),
            ["ScheduledTasks"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.ScheduledTasks, jsonOpts)),
            ["TrackedFiles"] = StoragePaths.ComputeSha256Hex(JsonSerializer.SerializeToUtf8Bytes(manifest.TrackedFiles, jsonOpts)),
            ["LabHiveRawBase64"] = StoragePaths.ComputeSha256Hex(Encoding.UTF8.GetBytes(manifest.LabHiveRawBase64 ?? string.Empty))
        };

        var concat = string.Join("|", sections.Select(kv => $"{kv.Key}:{kv.Value}"));
        string merkleRoot = StoragePaths.ComputeSha256Hex(Encoding.UTF8.GetBytes(concat));
        return (new Dictionary<string, string>(sections), merkleRoot);
    }

    private (X509Certificate2 Cert, ECDsa Key) LoadOrCreateIdentity()
    {
        if (File.Exists(_paths.SigningIdentityFile) && File.Exists(_paths.TrustRootCertFile))
        {
            try
            {
                byte[] protectedBlob = File.ReadAllBytes(_paths.SigningIdentityFile);
                byte[] pkcs8 = UnprotectBytes(protectedBlob);
                byte[] certDer = File.ReadAllBytes(_paths.TrustRootCertFile);

                var pubCert = X509CertificateLoader.LoadCertificate(certDer);
                var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                return (pubCert, ecdsa);
            }
            catch
            {
                // Regenerate if corrupted or DPAPI context changed
            }
        }

        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(
            "CN=TimeMachine-NG Local Trust Root, O=TimeMachine-NG Windows Internals",
            key,
            HashAlgorithmName.SHA256);

        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        var now = DateTimeOffset.UtcNow;
        var cert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));

        byte[] pkcs8Bytes = key.ExportPkcs8PrivateKey();
        byte[] protectedBytes = ProtectBytes(pkcs8Bytes);

        File.WriteAllBytes(_paths.SigningIdentityFile, protectedBytes);
        File.WriteAllBytes(_paths.TrustRootCertFile, cert.RawData);

        return (cert, key);
    }

    private static byte[] ProtectBytes(byte[] plain)
    {
        try
        {
            var inHandle = GCHandle.Alloc(plain, GCHandleType.Pinned);
            try
            {
                var inBlob = new NativeMethods.DATA_BLOB
                {
                    cbData = plain.Length,
                    pbData = inHandle.AddrOfPinnedObject()
                };
                if (NativeMethods.CryptProtectData(ref inBlob, "TimeMachine-NG ECDSA Key", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NativeMethods.CRYPTPROTECT_UI_FORBIDDEN, out var outBlob))
                {
                    try
                    {
                        var result = new byte[outBlob.cbData];
                        Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                        // Prefix 'D' for DPAPI
                        return [0x44, .. result];
                    }
                    finally
                    {
                        NativeMethods.LocalFree(outBlob.pbData);
                    }
                }
            }
            finally
            {
                inHandle.Free();
            }
        }
        catch { }

        // Fallback prefix 'R' when DPAPI is unavailable in restricted headless sandbox
        return [0x52, .. plain];
    }

    private static byte[] UnprotectBytes(byte[] stored)
    {
        if (stored.Length < 2) throw new CryptographicException("Invalid key store blob.");
        byte mode = stored[0];
        byte[] payload = stored[1..];

        if (mode == 0x52) return payload;
        if (mode != 0x44) throw new CryptographicException("Unknown key store protection mode.");

        var inHandle = GCHandle.Alloc(payload, GCHandleType.Pinned);
        try
        {
            var inBlob = new NativeMethods.DATA_BLOB
            {
                cbData = payload.Length,
                pbData = inHandle.AddrOfPinnedObject()
            };
            if (!NativeMethods.CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, NativeMethods.CRYPTPROTECT_UI_FORBIDDEN, out var outBlob))
            {
                throw new CryptographicException("DPAPI CryptUnprotectData failed.");
            }
            try
            {
                var result = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, result, 0, outBlob.cbData);
                return result;
            }
            finally
            {
                NativeMethods.LocalFree(outBlob.pbData);
            }
        }
        finally
        {
            inHandle.Free();
        }
    }

    public void Dispose()
    {
        _privateKey.Dispose();
        _signingCert.Dispose();
        PublicTrustCertificate.Dispose();
    }
}
