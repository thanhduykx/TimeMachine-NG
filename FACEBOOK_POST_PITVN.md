Mình vừa build xong một project nhỏ khá vui bằng .NET 10 + Win32 Kernel Internals: **TimeMachine-NG — "Cô Hoàn Nguyên" của Windows (bản chơi được)** 🛡️🧊

Ý tưởng ban đầu rất đơn giản: trước khi test tool lạ hay "nghịch dại" trên Windows, có một nút bấm để:
1. Chụp toàn bộ trạng thái hệ thống trọng yếu vào 1 file **signed** (`.tmng`).
2. Vào **Chế độ Thí Nghiệm (Deep Freeze mini)** — nghịch xong reset là sạch.
3. Hoặc bấm **1-Click Hoàn Nguyên** sau khi dính malware giả lập → máy sạch bóng như chưa từng cài gì.

---

### ⚙️ Bên dưới có gì để vọc Windows Internals?
Project viết thuần **`.NET 10.0-windows`**, **0 thư viện NuGet bên ngoài**, gọi thẳng Win32 API (`ktmw32.dll`, `advapi32.dll`, `kernel32.dll`, `crypt32.dll`):

- **Snapshot toàn diện 6 phân hệ & Ký số ECDSA P-256 (`.tmng`)**:
  - Thu thập Registry Persistence (`Run`, `RunOnce`, `Winlogon`, `IFEO`, `Session Manager`, `ms-settings` UAC Bypass...), Drivers (`.sys`), Windows Services, Installed Apps & Startup, `hosts` & Proxy, Scheduled Tasks.
  - Đóng gói GZip + **SHA-256 Merkle Tree** + chữ ký số **ECDSA NIST P-256** (private key bọc qua Windows DPAPI `CryptProtectData`). Sửa 1 byte hay tráo cert là bị chặn ngay.
- **1-Click Rollback bằng Kernel Transaction Manager (`ktmw32.dll`)**:
  - Dùng `CreateTransaction`, `CommitTransaction`, `RollbackTransaction` (TxR / TxF + compensating-undo) để hoàn nguyên Registry Hive và file trong Arena, kết liễu tiến trình implant đang chạy, và kiểm toán lại `0 diff`.
- **Phòng Lab Malware An Toàn & Forensic Diff (MITRE ATT&CK)**:
  - Có sẵn 4 kịch bản giả lập an toàn trên NTFS Arena + NT Kernel AppKey Hive (`LabHive.hiv`): Dropper Autorun (`T1547.001`), Browser/Hosts Hijack (`T1565.001`), Stealth Persistence/Rootkit (`T1548.002`, `T1546.012`, `T1014`...), và Mini Ransomware (`T1486` mã hóa `.locked_demo`).
  - So sánh diff ra **Threat Score (0–100)** + ánh xạ từng artifact sang kỹ thuật **MITRE ATT&CK**.
- **Chế độ Thí Nghiệm (Mini Deep Freeze)**:
  - **CoW Session Freeze**: Tạo key `REG_OPTION_VOLATILE` (chỉ sống trên RAM kernel, reboot là tự mất) + `FileSystemWatcher` / `RegNotifyChangeKeyValue` ghi journal.
  - **Strict Active Write-Lock**: Giữ kernel handle đọc độc quyền (`FILE_SHARE_READ`) + `ReadOnly` để OS chặn ghi ở tầng I/O Manager.
- **Internals Lab**: Đọc trực tiếp binary **Registry Hive (`regf` / `hbin` / `nk` root cell / XOR-32 Header Checksum)**, thử nghiệm `ktmw32` transaction trực tiếp, kiểm tra `SeBackupPrivilege` / `uwfmgr` / `vssadmin`.

---

### 🚀 Chạy thử
- Repo GitHub: https://github.com/thanhduykx/TimeMachine-NG
- Mở GUI (WPF): chạy `run-gui.bat`
- Chạy Demo CLI 1-Click: chạy `run-demo.bat`
- Chạy bộ test tự động (12/12):
  `dotnet run --project tests\TimeMachineNG.Tests\TimeMachineNG.Tests.csproj -c Release`

Anh em nào thích vọc Windows Internals (KTM, `regf`/`hbin`, DPAPI, Deep Freeze) hoặc muốn góp ý thêm tính năng (ví dụ filter driver / VSS integration sâu hơn) thì vào xem thử và cho mình xin feedback nhé! 🙌

#TimeMachineNG #WindowsInternals #DotNet10 #CyberSecurity #MalwareLab #PITVN
