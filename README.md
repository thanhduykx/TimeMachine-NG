# TimeMachine-NG — "Cô Hoàn Nguyên" Của Windows (Bản Chơi Được)

TimeMachine-NG là công cụ **System Snapshot, 1-Click Transactional Rollback & Mini Deep Freeze** cho Windows, được xây dựng thuần bằng `.NET 10.0-windows` (`net10.0-windows`) + Win32 Kernel Internals (`ktmw32.dll`, `advapi32.dll`, `kernel32.dll`, `crypt32.dll`) với **0 thư viện NuGet bên ngoài**.

## Tính Năng Chính

1. **Snapshot Toàn Diện & Ký Số ECDSA P-256 (`.tmng`)**
   - Thu thập 6 phân hệ trọng yếu của Windows: **Registry Persistence** (`Run`, `RunOnce`, `Winlogon`, `IFEO`, `Session Manager`, `ms-settings` UAC Bypass, `Internet Settings`), **Kernel & FS Drivers** (`.sys`), **Windows Services**, **Installed Apps & Startup Folders**, **Hosts File & Proxy**, và **Scheduled Tasks**.
   - Đóng gói vào định dạng nhị phân `.tmng` nén GZip, bảo vệ bằng **SHA-256 Merkle Tree** và chữ ký số **ECDSA NIST P-256** (khóa riêng được bảo vệ qua Windows DPAPI `CryptProtectData`). Phát hiện & chặn ngay lập tức nếu kẻ tấn công sửa dù chỉ **1 byte** hoặc tráo chứng thư số.

2. **Phòng Thử Nghiệm Malware 1-Click ("Bản Chơi Được") & Pháp Y MITRE ATT&CK**
   - Thả 4 kịch bản malware giả lập an toàn ngay trên NTFS Arena & Windows NT Kernel AppKey Hive (`LabHive.hiv`):
     - `DropperAutorun` (`T1547.001` + tiến trình ngầm `--benign-implant` thật)
     - `BrowserAndHostsHijack` (`T1565.001` + `T1090.001` + Adware Uninstall)
     - `StealthPersistenceAndRootkit` (`T1548.002` UAC Bypass, `T1546.012` IFEO TaskMgr hijack, `T1547.004` Winlogon Userinit, unsigned `.sys` driver `T1014`, rogue service `T1543.003`, scheduled task `T1053.005`)
     - `MiniRansomwareDemo` (`T1486` — mã hóa `.locked_demo` các tài liệu mẫu trong Arena và thả ransom note)
   - Quét so sánh (Forensic Diff) tính **Threat Score (0–100)** và ánh xạ từng thay đổi sang **MITRE ATT&CK**.

3. **Hoàn Nguyên 1-Click Bằng Kernel Transaction Manager (`ktmw32.dll`)**
   - Xác minh chữ ký ECDSA + Merkle Root của file `.tmng`.
   - Tạo snapshot dự phòng `AutoUndo`, kết liễu tiến trình implant đang chạy, mở transaction qua `CreateTransaction` (`ktmw32.dll`), khôi phục Registry Hive + các file bị mã hóa/xóa + dọn sạch artifact malware, gọi `CommitTransaction`, và kiểm toán lại `0 diff`.

4. **Chế Độ Thí Nghiệm (Deep Freeze Mini)**
   - **CoW Session Freeze**: Tạo khóa kernel `REG_OPTION_VOLATILE` (chỉ tồn tại trên RAM, tự bay màu khi reboot) + `FileSystemWatcher` + `RegNotifyChangeKeyValue` ghi lại mọi thay đổi vào `write-journal.jsonl`. Khi chạy `simulate-reboot` / `--on-boot-check`, máy quay về nguyên trạng ban đầu.
   - **Strict Active Write-Lock**: Giữ kernel handle đọc độc quyền (`FILE_SHARE_READ`) + thuộc tính `ReadOnly` và bộ chặn thời gian thực để ngăn ghi đè trực tiếp vào các file được bảo vệ.

5. **Windows Internals Lab (`regf` / `hbin` / `KTM` / `VSS`)**
   - Phân tích cấu trúc nhị phân **NT Registry Hive (`regf` base block, `hbin` chunks, `nk` root cell, và thuật toán XOR-32 Header Checksum)**.
   - Playground tương tác trực tiếp với `ktmw32!CreateTransaction`, `RollbackTransaction`, `CommitTransaction`.
   - Kiểm tra `SeBackupPrivilege`, `SeRestorePrivilege`, `uwfmgr.exe` (UWF), và `vssadmin list shadows`.

## Cách Chạy Nhanh

- **Mở giao diện WPF Desktop:** chạy `run-gui.bat` (hoặc `dotnet run --project src/TimeMachineNG.App/TimeMachineNG.App.csproj -c Release`).
- **Chạy Demo 1-Click trên Terminal:** chạy `run-demo.bat` (hoặc `dotnet run --project src/TimeMachineNG.CLI/TimeMachineNG.CLI.csproj -c Release -- demo`).
- **Chạy Bộ Test Tự Động (12/12):**
  ```powershell
  dotnet run --project tests\TimeMachineNG.Tests\TimeMachineNG.Tests.csproj -c Release
  ```

## Windows Internals Deep-Dive

- **Binary Registry Hive (`regf` / `hbin`) & `advapi32!RegLoadAppKeyW`**:
  - `LabHive.hiv` được load trực tiếp bằng NT Kernel thông qua `RegLoadAppKeyW(..., REG_PROCESS_APPKEY)`.
  - `HiveBinaryInspector` đọc trực tiếp cấu trúc nhị phân 4096-byte `regf` base block (`0x00` magic `"regf"`, `0x04`/`0x08` Primary & Secondary Sequence Numbers, `0x24` `RootCellOffset` trỏ tới `"nk"` cell, `0x1000` các khối `hbin` và kích thước cell âm/dương).
  - Kiểm tra toàn vẹn header bằng thuật toán **XOR-32 Checksum** trên 127 `uint32` words đầu tiên (`0x000..0x1FB`, chuẩn hóa `0xFFFFFFFF -> 0xFFFFFFFE`, `0x00000000 -> 0x00000001`) so sánh với giá trị tại `0x1FC`.
- **Kernel Transaction Manager (`ktmw32.dll`) — TxR & TxF**:
  - `KtmTransactionScope` gọi `CreateTransaction`, `CommitTransaction`, `RollbackTransaction` và `GetTransactionInformation` trực tiếp từ `ktmw32.dll`.
  - Hỗ trợ `CreateFileTransactedW` / `DeleteFileTransactedW` (TxF) và `RegCreateKeyTransactedW` (TxR) kết hợp cơ chế compensating-undo khi thao tác trên AppKey hive hoặc volume tắt TxF.
- **Deep Freeze Mini (`REG_OPTION_VOLATILE` & Kernel Handle Lock)**:
  - Khóa canary `VolatileFreezeCanary` tạo bằng `RegCreateKeyExW(..., REG_OPTION_VOLATILE = 0x00000001)` chỉ nằm trong paged pool RAM của kernel và tự động mất khi Windows khởi động lại.
  - Chế độ **Strict Active Write-Lock** giữ `FileStream(..., FileAccess.Read, FileShare.Read)` + `FileAttributes.ReadOnly` để OS chặn ghi ở mức I/O Manager (`ERROR_SHARING_VIOLATION`), kết hợp `FileSystemWatcher` và `RegNotifyChangeKeyValue`.
- **Container `.tmng` Signed**:
  - Cấu trúc: `Magic ("TMNG\x01\x00\x00\x00") | HeaderLen + UTF-8 Header | PayloadLen + GZip(Manifest JSON) | SignatureLen + ECDSA P-256 SHA-256`.
  - Khóa ký ECDSA P-256 được bảo vệ bằng Windows DPAPI (`crypt32!CryptProtectData`) và kiểm tra đối chiếu với cả `SignerPublicCert` lẫn `TrustRoot` cục bộ + **SHA-256 Merkle Tree**.


<!-- thanhduykx-authorship -->
## Authorship & Copyright

**Thanh Duy-Steve Author** · [@thanhduykx](https://github.com/thanhduykx)

Attribution and copyright information for original contributions is available in [AUTHORSHIP.md](AUTHORSHIP.md).
