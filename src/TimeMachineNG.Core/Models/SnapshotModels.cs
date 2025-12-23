// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Diagnostics.CodeAnalysis;
using System.Text.Json.Serialization;

namespace TimeMachineNG.Core.Models;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum SnapshotScopeMode
{
    LabArena,
    LiveSystem,
    Hybrid
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RegistryValueType
{
    None,
    [SuppressMessage("Naming", "CA1720:Identifier contains type name", Justification = "Matches Win32 REG_SZ naming in serialized .tmng schema.")]
    String,
    ExpandString,
    Binary,
    DWord,
    MultiString,
    QWord
}

public sealed record RegistryEntryRecord
{
    public required string HiveAndPath { get; init; }
    public string? ValueName { get; init; }
    public RegistryValueType ValueKind { get; init; }
    public string RawValueBase64 { get; init; } = string.Empty;
    public string DisplayValue { get; init; } = string.Empty;
    public string Category { get; init; } = "General";
    public bool IsLabArena { get; init; }
    public string Sha256 { get; init; } = string.Empty;

    [JsonIgnore]
    public string CompositeKey => $"{HiveAndPath}::{ValueName ?? "(KeyOnly)"}";
}

public sealed record DriverRecord
{
    public required string ServiceName { get; init; }
    public string DisplayName { get; init; } = string.Empty;
    public int DriverType { get; init; }
    public int StartType { get; init; }
    public string ImagePath { get; init; } = string.Empty;
    public string ResolvedFilePath { get; init; } = string.Empty;
    public string BinarySha256 { get; init; } = string.Empty;
    public bool FileExists { get; init; }
    public bool IsSignedOrTrusted { get; init; }
    public bool IsLabArena { get; init; }

    [JsonIgnore]
    public string CompositeKey => $"{(IsLabArena ? "LAB" : "LIVE")}::{ServiceName}";
}

public sealed record ServiceRecord
{
    public required string ServiceName { get; init; }
    public string DisplayName { get; init; } = string.Empty;
    public int ServiceType { get; init; }
    public int StartType { get; init; }
    public bool DelayedAutostart { get; init; }
    public string ImagePath { get; init; } = string.Empty;
    public string ServiceDll { get; init; } = string.Empty;
    public string ObjectName { get; init; } = string.Empty;
    public string CurrentState { get; init; } = "Unknown";
    public string BinarySha256 { get; init; } = string.Empty;
    public bool IsLabArena { get; init; }

    [JsonIgnore]
    public string CompositeKey => $"{(IsLabArena ? "LAB" : "LIVE")}::{ServiceName}";
}

public sealed record InstalledAppRecord
{
    public required string RegistryKeyPath { get; init; }
    public required string AppId { get; init; }
    public string DisplayName { get; init; } = string.Empty;
    public string DisplayVersion { get; init; } = string.Empty;
    public string Publisher { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public string UninstallString { get; init; } = string.Empty;
    public string InstallDate { get; init; } = string.Empty;
    public bool IsStartupItem { get; init; }
    public string StartupFilePath { get; init; } = string.Empty;
    public string StartupFileSha256 { get; init; } = string.Empty;
    public bool IsLabArena { get; init; }

    [JsonIgnore]
    public string CompositeKey => $"{(IsLabArena ? "LAB" : "LIVE")}::{(IsStartupItem ? "STARTUP" : "APP")}::{AppId}";
}

public sealed record HostsMappingEntry
{
    public required string IpAddress { get; init; }
    public required string Hostname { get; init; }
    public int LineNumber { get; init; }
    public bool IsSuspiciousRedirect { get; init; }
}

public sealed record HostsAndNetworkRecord
{
    public required string HostsFilePath { get; init; }
    public string RawBytesBase64 { get; init; } = string.Empty;
    public string Sha256 { get; init; } = string.Empty;
    public List<HostsMappingEntry> ParsedMappings { get; init; } = new();
    public bool ProxyEnabled { get; init; }
    public string ProxyServer { get; init; } = string.Empty;
    public string AutoConfigUrl { get; init; } = string.Empty;
    public List<string> CustomDnsServers { get; init; } = new();
    public bool IsLabArena { get; init; }

    [JsonIgnore]
    public string CompositeKey => $"{(IsLabArena ? "LAB" : "LIVE")}::{HostsFilePath}";
}

public sealed record ScheduledTaskRecord
{
    public required string TaskPath { get; init; }
    public required string TaskName { get; init; }
    public string Author { get; init; } = string.Empty;
    public string State { get; init; } = "Ready";
    public string Command { get; init; } = string.Empty;
    public string Arguments { get; init; } = string.Empty;
    public string RunLevel { get; init; } = "LeastPrivilege";
    public string TriggersSummary { get; init; } = string.Empty;
    public string XmlSha256 { get; init; } = string.Empty;
    public string RawXmlBase64 { get; init; } = string.Empty;
    public string BackingFilePath { get; init; } = string.Empty;
    public bool IsLabArena { get; init; }

    [JsonIgnore]
    public string CompositeKey => $"{(IsLabArena ? "LAB" : "LIVE")}::{TaskPath}\\{TaskName}";
}

public sealed record TrackedFileBlob
{
    public required string LogicalPath { get; init; }
    public required string PhysicalPath { get; init; }
    public string Sha256 { get; init; } = string.Empty;
    public long SizeBytes { get; init; }
    public DateTime LastWriteUtc { get; init; }
    public string RawContentBase64 { get; init; } = string.Empty;
    public bool IsLabArena { get; init; }
}

public sealed record RegfHbinSummary
{
    public long FileOffset { get; init; }
    public uint SizeBytes { get; init; }
    public int ActiveCellsCount { get; init; }
    public int FreeCellsCount { get; init; }
}

public sealed record RegfHeaderInfo
{
    public required string FilePath { get; init; }
    public long FileSizeBytes { get; init; }
    public string Magic { get; init; } = string.Empty;
    public bool IsValidMagic { get; init; }
    public uint PrimarySequenceNumber { get; init; }
    public uint SecondarySequenceNumber { get; init; }
    public bool IsCleanShutdown { get; init; }
    public DateTime LastWrittenUtc { get; init; }
    public uint MajorVersion { get; init; }
    public uint MinorVersion { get; init; }
    public uint FileType { get; init; }
    public uint FileFormat { get; init; }
    public uint RootCellOffset { get; init; }
    public uint HiveBinsDataSize { get; init; }
    public uint ClusteringFactor { get; init; }
    public string EmbeddedFileName { get; init; } = string.Empty;
    public uint StoredChecksum { get; init; }
    public uint CalculatedChecksum { get; init; }
    public bool IsChecksumValid { get; init; }
    public string RootCellSignature { get; init; } = string.Empty;
    public List<RegfHbinSummary> Hbins { get; init; } = new();
    public string First512BytesHexPreview { get; init; } = string.Empty;
}

public sealed class SystemSnapshotManifest
{
    public string SnapshotId { get; set; } = Guid.NewGuid().ToString("D");
    public string Label { get; set; } = "Baseline";
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;
    public string MachineName { get; set; } = Environment.MachineName;
    public string OsVersion { get; set; } = Environment.OSVersion.VersionString;
    public string UserName { get; set; } = Environment.UserName;
    public bool IsElevatedAdmin { get; set; }
    public SnapshotScopeMode ScopeMode { get; set; } = SnapshotScopeMode.Hybrid;
    public string? VssShadowCopyId { get; set; }
    public RegfHeaderInfo? LabHiveHeaderSummary { get; set; }
    public string? LabHiveRawBase64 { get; set; }

    public List<RegistryEntryRecord> RegistryEntries { get; set; } = new();
    public List<DriverRecord> Drivers { get; set; } = new();
    public List<ServiceRecord> Services { get; set; } = new();
    public List<InstalledAppRecord> InstalledApps { get; set; } = new();
    public List<HostsAndNetworkRecord> HostsSnapshots { get; set; } = new();
    public List<ScheduledTaskRecord> ScheduledTasks { get; set; } = new();
    public List<TrackedFileBlob> TrackedFiles { get; set; } = new();

    public Dictionary<string, string> ArtifactMerkleHashes { get; set; } = new();
    public string MerkleRootSha256 { get; set; } = string.Empty;
}

public sealed record TmngFileHeader
{
    public string FormatVersion { get; init; } = "1.0";
    public required string SnapshotId { get; init; }
    public required string Label { get; init; }
    public DateTime CreatedAtUtc { get; init; }
    public required string MachineName { get; init; }
    public SnapshotScopeMode ScopeMode { get; init; }
    public required string MerkleRootSha256 { get; init; }
    public required string SignerThumbprint { get; init; }
    public required string SignerPublicCertDerBase64 { get; init; }
    public Dictionary<string, int> ItemCounts { get; init; } = new();
}

public sealed record SnapshotVerificationSummary
{
    public required string FilePath { get; init; }
    public required TmngFileHeader Header { get; init; }
    public long FileSizeBytes { get; init; }
    public bool SignatureValid { get; init; }
    public bool TrustRootMatched { get; init; }
    public bool MerkleRootValid { get; init; }
    public string ComputedMerkleRoot { get; init; } = string.Empty;
    public string StatusMessage { get; init; } = string.Empty;
}
