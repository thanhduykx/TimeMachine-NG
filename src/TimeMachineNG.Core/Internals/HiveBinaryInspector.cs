// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using TimeMachineNG.Core.Models;

namespace TimeMachineNG.Core.Internals;

/// <summary>
/// Parses raw Windows NT Registry Hive binary files ("regf" base block and "hbin" hive bins)
/// and verifies the kernel XOR-32 header checksum.
/// </summary>
public static class HiveBinaryInspector
{
    public const uint RegfMagic = 0x66676572; // "regf"
    public const uint HbinMagic = 0x6E696268; // "hbin"

    public static RegfHeaderInfo ParseFile(string hivePath)
    {
        var bytes = File.ReadAllBytes(hivePath);
        return ParseBytes(hivePath, bytes);
    }

    public static RegfHeaderInfo ParseBytes(string displayPath, ReadOnlySpan<byte> data)
    {
        if (data.Length < 4096)
        {
            return new RegfHeaderInfo
            {
                FilePath = displayPath,
                FileSizeBytes = data.Length,
                Magic = data.Length >= 4 ? Encoding.ASCII.GetString(data[..4]) : string.Empty,
                IsValidMagic = false
            };
        }

        uint magicVal = BinaryPrimitives.ReadUInt32LittleEndian(data[0x00..0x04]);
        string magicStr = Encoding.ASCII.GetString(data[0x00..0x04]);
        uint primarySeq = BinaryPrimitives.ReadUInt32LittleEndian(data[0x04..0x08]);
        uint secondarySeq = BinaryPrimitives.ReadUInt32LittleEndian(data[0x08..0x0C]);
        long fileTimeRaw = BinaryPrimitives.ReadInt64LittleEndian(data[0x0C..0x14]);
        uint majorVer = BinaryPrimitives.ReadUInt32LittleEndian(data[0x14..0x18]);
        uint minorVer = BinaryPrimitives.ReadUInt32LittleEndian(data[0x18..0x1C]);
        uint fileType = BinaryPrimitives.ReadUInt32LittleEndian(data[0x1C..0x20]);
        uint fileFormat = BinaryPrimitives.ReadUInt32LittleEndian(data[0x20..0x24]);
        uint rootCellOffset = BinaryPrimitives.ReadUInt32LittleEndian(data[0x24..0x28]);
        uint hiveBinsSize = BinaryPrimitives.ReadUInt32LittleEndian(data[0x28..0x2C]);
        uint clusteringFactor = BinaryPrimitives.ReadUInt32LittleEndian(data[0x2C..0x30]);

        string embeddedName = Encoding.Unicode.GetString(data[0x30..0x70]).TrimEnd('\0');
        uint storedChecksum = BinaryPrimitives.ReadUInt32LittleEndian(data[0x1FC..0x200]);
        uint calcChecksum = ComputeRegfHeaderChecksum(data[..508]);

        DateTime lastWrittenUtc;
        try
        {
            lastWrittenUtc = DateTime.FromFileTimeUtc(fileTimeRaw);
        }
        catch
        {
            lastWrittenUtc = DateTime.MinValue;
        }

        string rootCellSig = string.Empty;
        long absRootOffset = 0x1000L + rootCellOffset;
        if (absRootOffset + 6 <= data.Length)
        {
            rootCellSig = Encoding.ASCII.GetString(data.Slice((int)absRootOffset + 4, 2));
        }

        var hbins = new List<RegfHbinSummary>();
        long offset = 0x1000;
        while (offset + 32 <= data.Length)
        {
            uint binMagic = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset, 4));
            if (binMagic != HbinMagic) break;

            uint binSize = BinaryPrimitives.ReadUInt32LittleEndian(data.Slice((int)offset + 8, 4));
            if (binSize < 32 || offset + binSize > data.Length) break;

            var (activeCells, freeCells) = CountCellsInHbin(data.Slice((int)offset + 32, (int)binSize - 32));
            hbins.Add(new RegfHbinSummary
            {
                FileOffset = offset,
                SizeBytes = binSize,
                ActiveCellsCount = activeCells,
                FreeCellsCount = freeCells
            });

            offset += binSize;
        }

        return new RegfHeaderInfo
        {
            FilePath = displayPath,
            FileSizeBytes = data.Length,
            Magic = magicStr,
            IsValidMagic = magicVal == RegfMagic,
            PrimarySequenceNumber = primarySeq,
            SecondarySequenceNumber = secondarySeq,
            IsCleanShutdown = primarySeq == secondarySeq,
            LastWrittenUtc = lastWrittenUtc,
            MajorVersion = majorVer,
            MinorVersion = minorVer,
            FileType = fileType,
            FileFormat = fileFormat,
            RootCellOffset = rootCellOffset,
            HiveBinsDataSize = hiveBinsSize,
            ClusteringFactor = clusteringFactor,
            EmbeddedFileName = embeddedName,
            StoredChecksum = storedChecksum,
            CalculatedChecksum = calcChecksum,
            IsChecksumValid = storedChecksum == calcChecksum,
            RootCellSignature = rootCellSig,
            Hbins = hbins,
            First512BytesHexPreview = FormatHexDump(data[..Math.Min(512, data.Length)])
        };
    }

    public static uint ComputeRegfHeaderChecksum(ReadOnlySpan<byte> first508Bytes)
    {
        uint sum = 0;
        int words = Math.Min(127, first508Bytes.Length / 4);
        for (int i = 0; i < words; i++)
        {
            sum ^= BinaryPrimitives.ReadUInt32LittleEndian(first508Bytes.Slice(i * 4, 4));
        }

        if (sum == 0xFFFFFFFF) return 0xFFFFFFFE;
        if (sum == 0x00000000) return 0x00000001;
        return sum;
    }

    private static (int active, int free) CountCellsInHbin(ReadOnlySpan<byte> cellsSpan)
    {
        int active = 0;
        int free = 0;
        int pos = 0;
        while (pos + 4 <= cellsSpan.Length)
        {
            int rawSize = BinaryPrimitives.ReadInt32LittleEndian(cellsSpan.Slice(pos, 4));
            if (rawSize == 0) break;

            int absSize = Math.Abs(rawSize);
            if (absSize < 4 || pos + absSize > cellsSpan.Length) break;

            if (rawSize < 0) active++;
            else free++;

            pos += absSize;
        }
        return (active, free);
    }

    private static string FormatHexDump(ReadOnlySpan<byte> bytes)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < bytes.Length; i += 16)
        {
            sb.Append(CultureInfo.InvariantCulture, $"{i:X4}: ");
            int lineLen = Math.Min(16, bytes.Length - i);
            for (int j = 0; j < 16; j++)
            {
                sb.Append(j < lineLen ? string.Create(CultureInfo.InvariantCulture, $"{bytes[i + j]:X2} ") : "   ");
            }
            sb.Append(" | ");
            for (int j = 0; j < lineLen; j++)
            {
                byte b = bytes[i + j];
                sb.Append(b is >= 32 and <= 126 ? (char)b : '.');
            }
            sb.AppendLine();
        }
        return sb.ToString();
    }
}
