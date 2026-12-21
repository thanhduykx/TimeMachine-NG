// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Crypto;

public enum TamperReason
{
    CorruptMagicHeader,
    TruncatedContainer,
    UntrustedSignerCertificate,
    SignatureMismatch,
    MerkleRootMismatch,
    CorruptCompressedPayload
}

public sealed class SnapshotTamperedException : Exception
{
    public TamperReason Reason { get; }

    public SnapshotTamperedException(TamperReason reason, string message, Exception? inner = null)
        : base(message, inner)
    {
        Reason = reason;
    }
}

/// <summary>
/// Binary signed snapshot container (.tmng v1):
/// [Magic 8B "TMNG\x01\x00\x00\x00"]
/// [HeaderLen 4B LE][HeaderJson UTF-8]
/// [PayloadLen 4B LE][GZip(SystemSnapshotManifest JSON)]
/// [SignatureLen 4B LE][ECDSA-P256-SHA256 Signature over Magic..Payload]
/// </summary>
public static class TmngContainerSerializer
{
    private static readonly byte[] MagicBytes = "TMNG\x01\x00\x00\x00"u8.ToArray();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = false };

    public static string SaveSigned(SystemSnapshotManifest manifest, SnapshotSigner signer, string outputPath)
    {
        var (sectionHashes, merkleRoot) = SnapshotSigner.ComputeMerkleTree(manifest);
        manifest.ArtifactMerkleHashes = sectionHashes;
        manifest.MerkleRootSha256 = merkleRoot;

        var header = new TmngFileHeader
        {
            SnapshotId = manifest.SnapshotId,
            Label = manifest.Label,
            CreatedAtUtc = manifest.CreatedAtUtc,
            MachineName = manifest.MachineName,
            ScopeMode = manifest.ScopeMode,
            MerkleRootSha256 = merkleRoot,
            SignerThumbprint = signer.SignerThumbprint,
            SignerPublicCertDerBase64 = Convert.ToBase64String(signer.PublicTrustCertificate.RawData),
            ItemCounts = new Dictionary<string, int>
            {
                ["Registry"] = manifest.RegistryEntries.Count,
                ["Drivers"] = manifest.Drivers.Count,
                ["Services"] = manifest.Services.Count,
                ["Apps"] = manifest.InstalledApps.Count,
                ["Hosts"] = manifest.HostsSnapshots.Count,
                ["Tasks"] = manifest.ScheduledTasks.Count,
                ["TrackedFiles"] = manifest.TrackedFiles.Count
            }
        };

        byte[] headerBytes = JsonSerializer.SerializeToUtf8Bytes(header, JsonOpts);
        byte[] manifestJsonBytes = JsonSerializer.SerializeToUtf8Bytes(manifest, JsonOpts);
        byte[] compressedPayload = CompressGzip(manifestJsonBytes);

        using var signedRegion = new MemoryStream();
        signedRegion.Write(MagicBytes);
        WriteInt32LE(signedRegion, headerBytes.Length);
        signedRegion.Write(headerBytes);
        WriteInt32LE(signedRegion, compressedPayload.Length);
        signedRegion.Write(compressedPayload);

        byte[] dataToSign = signedRegion.ToArray();
        byte[] signature = signer.SignPayload(dataToSign);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outputPath))!);
        using var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None);
        fs.Write(dataToSign);
        WriteInt32LE(fs, signature.Length);
        fs.Write(signature);
        fs.Flush(true);

        return outputPath;
    }

    public static (SystemSnapshotManifest Manifest, SnapshotVerificationSummary Verification) LoadAndVerify(
        string filePath,
        X509Certificate2? pinnedTrustCert = null)
    {
        byte[] allBytes = File.ReadAllBytes(filePath);
        if (allBytes.Length < MagicBytes.Length + 12)
        {
            throw new SnapshotTamperedException(TamperReason.TruncatedContainer, "File .tmng quá ngắn hoặc bị cắt cụt.");
        }

        if (!allBytes.AsSpan(0, MagicBytes.Length).SequenceEqual(MagicBytes))
        {
            throw new SnapshotTamperedException(TamperReason.CorruptMagicHeader, "Sai Magic Header .tmng — file không hợp lệ hoặc bị sửa phần đầu.");
        }

        int pos = MagicBytes.Length;
        int headerLen = ReadInt32LE(allBytes, ref pos);
        if (headerLen <= 0 || pos + headerLen + 4 > allBytes.Length)
        {
            throw new SnapshotTamperedException(TamperReason.TruncatedContainer, "Độ dài Header .tmng không hợp lệ.");
        }

        byte[] headerBytes = allBytes.AsSpan(pos, headerLen).ToArray();
        pos += headerLen;

        TmngFileHeader header;
        try
        {
            header = JsonSerializer.Deserialize<TmngFileHeader>(headerBytes)
                     ?? throw new InvalidDataException("Null header");
        }
        catch (Exception ex)
        {
            throw new SnapshotTamperedException(TamperReason.TruncatedContainer, "Header JSON bị hỏng.", ex);
        }

        int payloadLen = ReadInt32LE(allBytes, ref pos);
        if (payloadLen <= 0 || pos + payloadLen + 4 > allBytes.Length)
        {
            throw new SnapshotTamperedException(TamperReason.TruncatedContainer, "Độ dài Payload .tmng không hợp lệ.");
        }

        int signedRegionEnd = pos + payloadLen;
        byte[] compressedPayload = allBytes.AsSpan(pos, payloadLen).ToArray();
        pos += payloadLen;

        int sigLen = ReadInt32LE(allBytes, ref pos);
        if (sigLen <= 0 || pos + sigLen != allBytes.Length)
        {
            throw new SnapshotTamperedException(TamperReason.TruncatedContainer, "Độ dài chữ ký số ECDSA không khớp.");
        }

        byte[] signature = allBytes.AsSpan(pos, sigLen).ToArray();

        X509Certificate2 embeddedCert;
        try
        {
            embeddedCert = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(header.SignerPublicCertDerBase64));
        }
        catch (Exception ex)
        {
            throw new SnapshotTamperedException(TamperReason.UntrustedSignerCertificate, "Chứng thư số nhúng trong .tmng không hợp lệ.", ex);
        }

        using (embeddedCert)
        {
            bool trustMatched = true;
            if (pinnedTrustCert is not null)
            {
                trustMatched = string.Equals(embeddedCert.Thumbprint, pinnedTrustCert.Thumbprint, StringComparison.OrdinalIgnoreCase) &&
                               embeddedCert.RawData.AsSpan().SequenceEqual(pinnedTrustCert.RawData);
                if (!trustMatched)
                {
                    throw new SnapshotTamperedException(
                        TamperReason.UntrustedSignerCertificate,
                        $"CẢNH BÁO GIẢ MẠO: Chứng thư số ({embeddedCert.Thumbprint}) KHÔNG khớp Trust Root cục bộ ({pinnedTrustCert.Thumbprint})!");
                }
            }

            if (!SnapshotSigner.VerifySignature(embeddedCert, allBytes.AsSpan(0, signedRegionEnd), signature))
            {
                throw new SnapshotTamperedException(
                    TamperReason.SignatureMismatch,
                    "CHỮ KÝ SỐ ECDSA P-256 KHÔNG HỢP LỆ! File snapshot đã bị chỉnh sửa sau khi ký.");
            }

            SystemSnapshotManifest manifest;
            try
            {
                byte[] jsonBytes = DecompressGzip(compressedPayload);
                manifest = JsonSerializer.Deserialize<SystemSnapshotManifest>(jsonBytes)
                           ?? throw new InvalidDataException("Null manifest");
            }
            catch (Exception ex)
            {
                throw new SnapshotTamperedException(TamperReason.CorruptCompressedPayload, "Không thể giải nén payload snapshot.", ex);
            }

            var (_, computedMerkle) = SnapshotSigner.ComputeMerkleTree(manifest);
            if (!string.Equals(computedMerkle, header.MerkleRootSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new SnapshotTamperedException(
                    TamperReason.MerkleRootMismatch,
                    $"SHA-256 Merkle Root không khớp! Expected={header.MerkleRootSha256}, Actual={computedMerkle}");
            }

            var summary = new SnapshotVerificationSummary
            {
                FilePath = filePath,
                Header = header,
                FileSizeBytes = allBytes.Length,
                SignatureValid = true,
                TrustRootMatched = trustMatched,
                MerkleRootValid = true,
                ComputedMerkleRoot = computedMerkle,
                StatusMessage = $"HỢP LỆ (ECDSA P-256 + Merkle SHA-256 Verified | {header.SignerThumbprint[..12]}...)"
            };

            return (manifest, summary);
        }
    }

    public static TmngFileHeader PeekHeaderOnly(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var br = new BinaryReader(fs);
        byte[] magic = br.ReadBytes(MagicBytes.Length);
        if (!magic.AsSpan().SequenceEqual(MagicBytes))
            throw new InvalidDataException("Not a valid .tmng file.");
        int headerLen = br.ReadInt32();
        byte[] headerBytes = br.ReadBytes(headerLen);
        return JsonSerializer.Deserialize<TmngFileHeader>(headerBytes)
               ?? throw new InvalidDataException("Invalid .tmng header.");
    }

    /// <summary>
    /// Creates a copy of a signed .tmng file with 1 single bit flipped in the payload/signature
    /// for interactive tamper-detection demonstrations.
    /// </summary>
    public static void CreateTamperedCopyForDemo(string sourcePath, string destPath, bool flipInPayload = true)
    {
        byte[] bytes = File.ReadAllBytes(sourcePath);
        int pos = MagicBytes.Length;
        int headerLen = ReadInt32LE(bytes, ref pos);
        pos += headerLen;
        int payloadLen = ReadInt32LE(bytes, ref pos);
        int targetIdx = flipInPayload ? pos + Math.Min(12, payloadLen / 2) : bytes.Length - 4;
        bytes[targetIdx] ^= 0x01;
        File.WriteAllBytes(destPath, bytes);
    }

    private static byte[] CompressGzip(byte[] raw)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true))
        {
            gz.Write(raw, 0, raw.Length);
        }
        return ms.ToArray();
    }

    private static byte[] DecompressGzip(byte[] compressed)
    {
        using var input = new MemoryStream(compressed);
        using var gz = new GZipStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        gz.CopyTo(output);
        return output.ToArray();
    }

    private static void WriteInt32LE(Stream s, int value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(buf, value);
        s.Write(buf);
    }

    private static int ReadInt32LE(byte[] data, ref int pos)
    {
        int val = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(pos, 4));
        pos += 4;
        return val;
    }
}
