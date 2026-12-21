// Copyright (c) Thanh Duy-Steve Author (@thanhduykx) - original contributions. https://github.com/thanhduykx
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Windows;
using System.Windows.Input;
using TimeMachineNG.Core;
using TimeMachineNG.Core.Collectors;
using TimeMachineNG.Core.Crypto;
using TimeMachineNG.Core.Diff;
using TimeMachineNG.Core.ExperimentMode;
using TimeMachineNG.Core.Internals;
using TimeMachineNG.Core.Models;
using TimeMachineNG.Core.Rollback;
using TimeMachineNG.Core.Simulation;

namespace TimeMachineNG.App.ViewModels;

public sealed record SnapshotItemRow(
    string FileName,
    string FullPath,
    string Label,
    string CreatedLocal,
    string MerkleShort,
    string SizeText,
    string SummaryText);

public sealed record ArenaFilePreviewRow(string FileName, string StatusBadge, string PreviewText);

public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly StoragePaths _paths;
    private readonly LabRegistryArena _labArena;
    private readonly SnapshotSigner _signer;
    private readonly ExperimentFreezeEngine _freezeEngine;

    private KtmTransactionScope? _interactiveKtmTx;
    private string _statusBadgeText = "🛡️ MÁY SẠCH AN TOÀN (CHƯA QUÉT)";
    private string _statusBannerColor = "#10B981";
    private string _privilegeBannerText = string.Empty;
    private string _freezeStatusText = "🧊 Chế độ Thí Nghiệm: TẮT";
    private string _diffSummaryText = "Chưa có dữ liệu so sánh. Hãy chụp Snapshot sạch rồi thử thả Malware!";
    private string _hiveInspectorReport = "Bấm [Phân Tích Binary Hive] để đọc cấu trúc regf / hbin từ Windows NT Kernel.";
    private string _ktmPlaygroundStatus = "KTM Playground: Sẵn sàng gọi ktmw32!CreateTransaction.";
    private string _vssReportText = string.Empty;
    private string _activityLog = string.Empty;
    private SnapshotItemRow? _selectedSnapshot;

    private int _registryCount;
    private int _driversCount;
    private int _servicesCount;
    private int _appsCount;
    private int _hostsCount;
    private int _tasksCount;
    private int _threatScore;

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<DiffItem> DiffItems { get; } = new();
    public ObservableCollection<SnapshotItemRow> Snapshots { get; } = new();
    public ObservableCollection<EphemeralWriteEvent> FreezeJournal { get; } = new();
    public ObservableCollection<ArenaFilePreviewRow> ArenaFiles { get; } = new();

    public string StatusBadgeText { get => _statusBadgeText; set => SetProp(ref _statusBadgeText, value); }
    public string StatusBannerColor { get => _statusBannerColor; set => SetProp(ref _statusBannerColor, value); }
    public string PrivilegeBannerText { get => _privilegeBannerText; set => SetProp(ref _privilegeBannerText, value); }
    public string FreezeStatusText { get => _freezeStatusText; set => SetProp(ref _freezeStatusText, value); }
    public string DiffSummaryText { get => _diffSummaryText; set => SetProp(ref _diffSummaryText, value); }
    public string HiveInspectorReport { get => _hiveInspectorReport; set => SetProp(ref _hiveInspectorReport, value); }
    public string KtmPlaygroundStatus { get => _ktmPlaygroundStatus; set => SetProp(ref _ktmPlaygroundStatus, value); }
    public string VssReportText { get => _vssReportText; set => SetProp(ref _vssReportText, value); }
    public string ActivityLog { get => _activityLog; set => SetProp(ref _activityLog, value); }
    public SnapshotItemRow? SelectedSnapshot { get => _selectedSnapshot; set => SetProp(ref _selectedSnapshot, value); }

    public int RegistryCount { get => _registryCount; set => SetProp(ref _registryCount, value); }
    public int DriversCount { get => _driversCount; set => SetProp(ref _driversCount, value); }
    public int ServicesCount { get => _servicesCount; set => SetProp(ref _servicesCount, value); }
    public int AppsCount { get => _appsCount; set => SetProp(ref _appsCount, value); }
    public int HostsCount { get => _hostsCount; set => SetProp(ref _hostsCount, value); }
    public int TasksCount { get => _tasksCount; set => SetProp(ref _tasksCount, value); }
    public int ThreatScore { get => _threatScore; set => SetProp(ref _threatScore, value); }

    public ICommand TakeSnapshotCommand { get; }
    public ICommand OneClickRollbackCommand { get; }
    public ICommand ScanDiffCommand { get; }
    public ICommand InfectDropperCommand { get; }
    public ICommand InfectHijackCommand { get; }
    public ICommand InfectStealthCommand { get; }
    public ICommand InfectRansomCommand { get; }
    public ICommand InfectComboCommand { get; }
    public ICommand VerifySelectedSnapshotCommand { get; }
    public ICommand TamperTestSelectedCommand { get; }
    public ICommand EnableFreezeCoWCommand { get; }
    public ICommand EnableFreezeWriteLockCommand { get; }
    public ICommand TestWriteBlockCommand { get; }
    public ICommand SimulateRebootWipeCommand { get; }
    public ICommand DisableFreezeCommand { get; }
    public ICommand InspectHiveCommand { get; }
    public ICommand KtmBeginCommand { get; }
    public ICommand KtmWriteTestCommand { get; }
    public ICommand KtmRollbackCommand { get; }
    public ICommand KtmCommitCommand { get; }
    public ICommand RefreshVssCommand { get; }

    public MainViewModel()
    {
        _paths = new StoragePaths();
        _labArena = new LabRegistryArena(_paths);
        _signer = new SnapshotSigner(_paths);
        _freezeEngine = new ExperimentFreezeEngine(_paths, _labArena, _signer);
        _freezeEngine.OnWriteIntercepted += ev =>
        {
            Application.Current?.Dispatcher.BeginInvoke(() =>
            {
                FreezeJournal.Insert(0, ev);
                if (FreezeJournal.Count > 100) FreezeJournal.RemoveAt(FreezeJournal.Count - 1);
            });
        };

        TakeSnapshotCommand = new RelayCommand(() => TakeSnapshot("Clean Snapshot"));
        OneClickRollbackCommand = new RelayCommand(ExecuteOneClickRollback);
        ScanDiffCommand = new RelayCommand(RunForensicScan);

        InfectDropperCommand = new RelayCommand(() => RunMalware(MalwareScenario.DropperAutorun));
        InfectHijackCommand = new RelayCommand(() => RunMalware(MalwareScenario.BrowserAndHostsHijack));
        InfectStealthCommand = new RelayCommand(() => RunMalware(MalwareScenario.StealthPersistenceAndRootkit));
        InfectRansomCommand = new RelayCommand(() => RunMalware(MalwareScenario.MiniRansomwareDemo));
        InfectComboCommand = new RelayCommand(() => RunMalware(MalwareScenario.ComboAll));

        VerifySelectedSnapshotCommand = new RelayCommand(VerifySelectedSnapshot);
        TamperTestSelectedCommand = new RelayCommand(TamperTestSelectedSnapshot);

        EnableFreezeCoWCommand = new RelayCommand(() => EnableFreeze(false));
        EnableFreezeWriteLockCommand = new RelayCommand(() => EnableFreeze(true));
        TestWriteBlockCommand = new RelayCommand(TestWriteBlockAttempt);
        SimulateRebootWipeCommand = new RelayCommand(SimulateRebootWipe);
        DisableFreezeCommand = new RelayCommand(DisableFreeze);

        InspectHiveCommand = new RelayCommand(InspectLabHive);
        KtmBeginCommand = new RelayCommand(KtmBegin);
        KtmWriteTestCommand = new RelayCommand(KtmWriteTest);
        KtmRollbackCommand = new RelayCommand(KtmRollback);
        KtmCommitCommand = new RelayCommand(KtmCommit);
        RefreshVssCommand = new RelayCommand(RefreshVss);

        InitializeDashboard();
    }

    private void InitializeDashboard()
    {
        ArenaWorkspaceInitializer.EnsureSeeded(_paths, _labArena);
        var privs = VssSnapshotBridge.InspectPrivilegesAndUwf();
        PrivilegeBannerText = $"DataRoot: {_paths.DataRoot} | Admin: {(privs.IsElevatedAdministrator ? "YES" : "NO (User+AppKey)")} | ECDSA P-256: {_signer.SignerThumbprint[..12]}...";

        RefreshSnapshotsList();
        if (Snapshots.Count == 0)
        {
            TakeSnapshot("Baseline_Initial_Clean");
        }
        else
        {
            RunForensicScan();
        }

        RefreshArenaPreview();
        RefreshFreezeStatusUi();
        RefreshVss();
        InspectLabHive();
        AppendLog("TimeMachine-NG đã sẵn sàng. Toàn bộ 6 bộ thu thập Windows hoạt động bình thường.");
    }

    public void TakeSnapshot(string label)
    {
        var collector = new SystemSnapshotCollectorOrchestrator(_paths, _labArena);
        var manifest = collector.Collect(label, SnapshotScopeMode.Hybrid);
        string outFile = Path.Combine(_paths.SnapshotsDir, $"snapshot-{DateTime.UtcNow:yyyyMMdd-HHmmss}.tmng");
        TmngContainerSerializer.SaveSigned(manifest, _signer, outFile);

        UpdateCollectorCounts(manifest);
        RefreshSnapshotsList();
        SelectedSnapshot = Snapshots.FirstOrDefault(s => s.FullPath == outFile) ?? Snapshots.FirstOrDefault();
        AppendLog($"[SNAPSHOT] Đã chụp & ký ECDSA P-256: {Path.GetFileName(outFile)} | Merkle={manifest.MerkleRootSha256[..12]}...");
        RunForensicScan();
    }

    private void RunMalware(MalwareScenario scenario)
    {
        var sim = new SafeMalwareSimulator(_paths, _labArena);
        var report = sim.RunScenario(scenario);
        foreach (var act in report.ActionsPerformed) AppendLog($"[MALWARE LAB] {act}");
        RefreshArenaPreview();
        RunForensicScan();
    }

    private void RunForensicScan()
    {
        var targetSnap = SelectedSnapshot ?? Snapshots.FirstOrDefault();
        if (targetSnap is null || !File.Exists(targetSnap.FullPath)) return;

        try
        {
            var (baseline, _) = TmngContainerSerializer.LoadAndVerify(targetSnap.FullPath, _signer.PublicTrustCertificate);
            var collector = new SystemSnapshotCollectorOrchestrator(_paths, _labArena);
            var current = collector.Collect("CurrentLiveState", baseline.ScopeMode);
            UpdateCollectorCounts(current);

            var diff = SnapshotDiffEngine.Compare(baseline, current);
            DiffItems.Clear();
            foreach (var item in diff.Items) DiffItems.Add(item);

            ThreatScore = diff.ThreatScore;
            DiffSummaryText = $"{diff.RiskVerdict} | Added={diff.AddedCount}, Modified={diff.ModifiedCount}, Deleted={diff.DeletedCount} | ThreatScore={diff.ThreatScore}/100";

            if (diff.IsClean)
            {
                StatusBadgeText = _freezeEngine.GetStatus().IsFrozen
                    ? "🧊 ĐANG ĐÓNG BĂNG (MÁY SẠCH 0 THAY ĐỔI)"
                    : "🛡️ MÁY SẠCH AN TOÀN (0 THAY ĐỔI)";
                StatusBannerColor = _freezeEngine.GetStatus().IsFrozen ? "#06B6D4" : "#10B981";
            }
            else
            {
                StatusBadgeText = $"☣️ PHÁT HIỆN XÂM NHẬP! ({diff.TotalChanges} Thay Đổi | Threat {diff.ThreatScore}/100)";
                StatusBannerColor = "#EF4444";
            }
        }
        catch (SnapshotTamperedException tex)
        {
            StatusBadgeText = $"🚨 FILE SNAPSHOT BỊ GIẢ MẠO ({tex.Reason})!";
            StatusBannerColor = "#EF4444";
            AppendLog($"[TAMPER ALERT] {tex.Message}");
        }
    }

    private void ExecuteOneClickRollback()
    {
        var targetSnap = SelectedSnapshot ?? Snapshots.FirstOrDefault();
        if (targetSnap is null)
        {
            AppendLog("[ROLLBACK] Chưa có snapshot để hoàn nguyên.");
            return;
        }

        try
        {
            var engine = new TransactionalRollbackEngine(_paths, _labArena, _signer);
            var res = engine.ExecuteOneClickRollback(targetSnap.FullPath);
            AppendLog($"[⚡ 1-CLICK ROLLBACK] Thành công trong {res.ElapsedMilliseconds} ms! TxId={res.KernelTransactionId} | KilledPIDs={res.KilledProcessIds.Count} | RestoredFiles={res.RestoredFilesCount} | WipedMalware={res.DeletedMalwareArtifactsCount} | RemainingLabDiffs={res.PostRollbackLabDiffCount}");
            RefreshSnapshotsList();
            RefreshArenaPreview();
            RunForensicScan();
        }
        catch (SnapshotTamperedException tex)
        {
            AppendLog($"[BLOCKED] TỪ CHỐI HOÀN NGUYÊN vì snapshot bị sửa đổi: {tex.Message}");
        }
        catch (Exception ex)
        {
            AppendLog($"[ERROR] Rollback lỗi: {ex.Message}");
        }
    }

    private void VerifySelectedSnapshot()
    {
        if (SelectedSnapshot is null) return;
        try
        {
            var (_, summary) = TmngContainerSerializer.LoadAndVerify(SelectedSnapshot.FullPath, _signer.PublicTrustCertificate);
            AppendLog($"[VERIFY OK] {SelectedSnapshot.FileName}: {summary.StatusMessage}");
        }
        catch (SnapshotTamperedException tex)
        {
            AppendLog($"[VERIFY FAIL] {tex.Reason}: {tex.Message}");
        }
    }

    private void TamperTestSelectedSnapshot()
    {
        if (SelectedSnapshot is null) return;
        string tampered = Path.Combine(_paths.SnapshotsDir, "tamper-demo-test.tmng");
        try
        {
            TmngContainerSerializer.CreateTamperedCopyForDemo(SelectedSnapshot.FullPath, tampered, flipInPayload: true);
            TmngContainerSerializer.LoadAndVerify(tampered, _signer.PublicTrustCertificate);
        }
        catch (SnapshotTamperedException tex)
        {
            AppendLog($"[TAMPER TEST PASS] Đã sửa 1 byte trong payload -> Hệ thống phát hiện & chặn ngay ({tex.Reason})!");
        }
        finally
        {
            if (File.Exists(tampered)) File.Delete(tampered);
        }
    }

    private void EnableFreeze(bool writeLock)
    {
        var manifest = _freezeEngine.EnableFreeze(writeLock);
        FreezeJournal.Clear();
        foreach (var ev in _freezeEngine.ReadWriteJournal()) FreezeJournal.Add(ev);
        RefreshFreezeStatusUi();
        AppendLog($"[DEEP FREEZE] Đã bật Chế Độ Thí Nghiệm (Session={manifest.SessionId} | WriteLock={writeLock} | VolatileRAMCanary={manifest.VolatileCanaryCreatedInKernelRam})");
        RunForensicScan();
    }

    private void TestWriteBlockAttempt()
    {
        try
        {
            string target = Path.Combine(_paths.ArenaDocumentsDir, "BaoCao_TaiChinh_2026.txt");
            File.AppendAllText(target, "\n[MALWARE_OVERWRITE_ATTEMPT]");
            AppendLog("[WRITE-TEST] Ghi thành công (CoW Session Mode — sẽ bị xóa sạch khi Simulate Reboot).");
        }
        catch (Exception ex)
        {
            AppendLog($"[WRITE-BLOCKED BY OS KERNEL] Chặn ghi thành công! ({ex.GetType().Name}: {ex.Message})");
        }
        RefreshArenaPreview();
        RunForensicScan();
    }

    private void SimulateRebootWipe()
    {
        try
        {
            var res = _freezeEngine.SimulateRebootOrBootCheck(keepFrozenAfterReboot: false);
            FreezeJournal.Clear();
            RefreshFreezeStatusUi();
            RefreshArenaPreview();
            RunForensicScan();
            AppendLog($"[REBOOT WIPE] Mô phỏng Restart hoàn tất ({res.ElapsedMilliseconds} ms) -> Máy sạch 0 thay đổi!");
        }
        catch (Exception ex)
        {
            AppendLog($"[REBOOT WIPE ERROR] {ex.Message}");
        }
    }

    private void DisableFreeze()
    {
        _freezeEngine.DisableFreeze();
        RefreshFreezeStatusUi();
        AppendLog("[DEEP FREEZE] Đã rã đông (Unfreeze).");
        RunForensicScan();
    }

    private void InspectLabHive()
    {
        var (info, _) = _labArena.ExportAndInspectLabHive();
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"File          : {info.FilePath} ({info.FileSizeBytes:N0} bytes)");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Magic Header  : \"{info.Magic}\" (Valid={info.IsValidMagic}) | Root Cell Sig: \"{info.RootCellSignature}\" at 0x{info.RootCellOffset:X}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"Sequence Nums : Primary={info.PrimarySequenceNumber}, Secondary={info.SecondarySequenceNumber} (CleanShutdown={info.IsCleanShutdown})");
        sb.AppendLine(CultureInfo.InvariantCulture, $"NT Hive Ver   : {info.MajorVersion}.{info.MinorVersion} | EmbeddedName: {info.EmbeddedFileName}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"XOR-32 Cksum  : Stored=0x{info.StoredChecksum:X8} vs Calculated=0x{info.CalculatedChecksum:X8} -> Valid={info.IsChecksumValid}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"HBIN Chunks   : {info.Hbins.Count} block(s)");
        foreach (var h in info.Hbins)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"  * Offset=0x{h.FileOffset:X}, Size={h.SizeBytes}B, ActiveCells={h.ActiveCellsCount}, FreeCells={h.FreeCellsCount}");
        }
        sb.AppendLine("\n--- First 512 Bytes (regf Base Block Hex Dump) ---");
        sb.AppendLine(info.First512BytesHexPreview);
        HiveInspectorReport = sb.ToString();
    }

    private void KtmBegin()
    {
        _interactiveKtmTx?.Dispose();
        _interactiveKtmTx = new KtmTransactionScope("TimeMachineNG_InteractiveLab");
        KtmPlaygroundStatus = $"[OPEN] TxId={_interactiveKtmTx.TransactionId:D} | Outcome={_interactiveKtmTx.QueryOutcome()}";
        AppendLog($"[KTM] CreateTransaction OK -> {_interactiveKtmTx.TransactionId:D}");
    }

    private void KtmWriteTest()
    {
        if (_interactiveKtmTx is null)
        {
            KtmBegin();
        }
        string probePath = Path.Combine(_paths.ArenaDir, "ktm_tx_probe.txt");
        _interactiveKtmTx!.WriteAllBytesTransacted(probePath, Encoding.UTF8.GetBytes($"KTM Probe at {DateTime.Now:O}"));
        KtmPlaygroundStatus = $"[STAGED] Đã ghi ktm_tx_probe.txt trong TxId={_interactiveKtmTx.TransactionId:D} (TxF={_interactiveKtmTx.UsedNativeKernelTxF})";
        AppendLog(KtmPlaygroundStatus);
    }

    private void KtmRollback()
    {
        if (_interactiveKtmTx is null) return;
        _interactiveKtmTx.Rollback();
        KtmPlaygroundStatus = $"[ROLLED BACK] Outcome={_interactiveKtmTx.QueryOutcome()} — File thử nghiệm đã bị hủy nguyên tử!";
        AppendLog(KtmPlaygroundStatus);
        _interactiveKtmTx.Dispose();
        _interactiveKtmTx = null;
    }

    private void KtmCommit()
    {
        if (_interactiveKtmTx is null) return;
        _interactiveKtmTx.Commit();
        KtmPlaygroundStatus = $"[COMMITTED] Outcome={_interactiveKtmTx.QueryOutcome()} — Đã chốt ghi xuống đĩa!";
        AppendLog(KtmPlaygroundStatus);
        _interactiveKtmTx.Dispose();
        _interactiveKtmTx = null;
    }

    private void RefreshVss()
    {
        var privs = VssSnapshotBridge.InspectPrivilegesAndUwf();
        var vss = VssSnapshotBridge.ListShadowCopies();
        var sb = new StringBuilder();
        sb.AppendLine(CultureInfo.InvariantCulture, $"Administrator  : {privs.IsElevatedAdministrator}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"SeBackupPriv   : {privs.SeBackupPrivilegeEnabled}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"SeRestorePriv  : {privs.SeRestorePrivilegeEnabled}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"UWF (uwfmgr)   : {(privs.UwfManagerAvailable ? privs.UwfManagerPath : "Không có trên bản Windows này")}");
        sb.AppendLine(CultureInfo.InvariantCulture, $"VSS Status     : {vss.DiagnosticMessage}");
        foreach (var s in vss.Shadows)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"  - {s.ShadowCopyId} | {s.ShadowCopyVolumeDevicePath} ({s.CreationTimeRaw})");
        }
        VssReportText = sb.ToString();
    }

    private void RefreshSnapshotsList()
    {
        string? prevSelected = SelectedSnapshot?.FullPath;
        Snapshots.Clear();
        if (!Directory.Exists(_paths.SnapshotsDir)) return;

        foreach (var file in Directory.EnumerateFiles(_paths.SnapshotsDir, "*.tmng").OrderByDescending(File.GetLastWriteTimeUtc))
        {
            try
            {
                var hdr = TmngContainerSerializer.PeekHeaderOnly(file);
                long kb = new FileInfo(file).Length / 1024;
                Snapshots.Add(new SnapshotItemRow(
                    Path.GetFileName(file),
                    file,
                    hdr.Label,
                    hdr.CreatedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                    hdr.MerkleRootSha256[..14] + "...",
                    $"{kb:N0} KB",
                    $"Reg={hdr.ItemCounts.GetValueOrDefault("Registry")}, Drv={hdr.ItemCounts.GetValueOrDefault("Drivers")}, Svc={hdr.ItemCounts.GetValueOrDefault("Services")}"));
            }
            catch { }
        }

        SelectedSnapshot = Snapshots.FirstOrDefault(s => s.FullPath == prevSelected) ?? Snapshots.FirstOrDefault();
    }

    private void RefreshArenaPreview()
    {
        ArenaFiles.Clear();
        foreach (var dir in new[] { _paths.ArenaDocumentsDir, _paths.ArenaDesktopDir })
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var file in Directory.EnumerateFiles(dir).OrderBy(f => f))
            {
                string name = Path.GetFileName(file);
                bool locked = name.EndsWith(".locked_demo", StringComparison.OrdinalIgnoreCase) ||
                              name.StartsWith("README_", StringComparison.OrdinalIgnoreCase);
                string preview;
                try
                {
                    var txt = File.ReadAllText(file, Encoding.UTF8);
                    preview = txt.Length > 140 ? txt[..140].Replace("\n", " ") + "..." : txt.Replace("\n", " ");
                }
                catch { preview = "(Binary / Locked)"; }

                ArenaFiles.Add(new ArenaFilePreviewRow(name, locked ? "☣️ BỊ MÃ HÓA / RANSOM" : "🛡️ SẠCH", preview));
            }
        }
    }

    private void RefreshFreezeStatusUi()
    {
        var st = _freezeEngine.GetStatus();
        FreezeStatusText = st.IsFrozen
            ? $"🧊 ĐANG ĐÓNG BĂNG (Session={st.SessionId} | WriteLock={(st.ActiveWriteLockEnabled ? "STRICT" : "CoW")})"
            : "🧊 Chế độ Thí Nghiệm: TẮT";
    }

    private void UpdateCollectorCounts(SystemSnapshotManifest m)
    {
        RegistryCount = m.RegistryEntries.Count;
        DriversCount = m.Drivers.Count;
        ServicesCount = m.Services.Count;
        AppsCount = m.InstalledApps.Count;
        HostsCount = m.HostsSnapshots.Sum(h => h.ParsedMappings.Count);
        TasksCount = m.ScheduledTasks.Count;
    }

    private void AppendLog(string msg)
    {
        string line = $"[{DateTime.Now:HH:mm:ss}] {msg}";
        ActivityLog = line + Environment.NewLine + ActivityLog;
    }

    private void SetProp<T>(ref T field, T value, [CallerMemberName] string? prop = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(prop));
    }

    public void Dispose()
    {
        _interactiveKtmTx?.Dispose();
        _freezeEngine.Dispose();
        _signer.Dispose();
        _labArena.Dispose();
    }
}
