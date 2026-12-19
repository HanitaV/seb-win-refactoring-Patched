# SEB for Windows – Tài liệu kiến trúc bảo mật / chống gian lận (bản đầy đủ)

> **Mục đích:** một AI hoặc lập trình viên chỉ cần đọc file này là hiểu toàn bộ logic chống gian lận: **hàm ở đâu, làm gì, chạy khi nào, đọc cấu hình nào, phản ứng ra sao**.
> Tài liệu bám theo mã nguồn của repo này (SEB 3.10.x). Mọi đường dẫn đều tính từ gốc repo. Tên cấu hình có dạng `Settings.<Nhóm>.<Thuộc tính>` (namespace `SafeExamBrowser.Settings`).
> File này thay thế và sửa lỗi cho `ANTI-CHEAT-MECHANISMS.md` / `ANTI-CHEAT-DETAILS.md`. Nếu có khác biệt, **tin file này**.

---

## Mục lục
0. [Thuật ngữ & quy ước](#0-thuật-ngữ--quy-ước)
1. [Mô hình tiến trình](#1-mô-hình-tiến-trình)
2. [Trình tự khởi động (Operation sequence)](#2-trình-tự-khởi-động-operation-sequence)
3. [Giám sát trong phiên (Responsibilities)](#3-giám-sát-trong-phiên-responsibilities)
4. [Lock Screen – cơ chế phản ứng chung](#4-lock-screen--cơ-chế-phản-ứng-chung)
5. [Integrity Module (native)](#5-integrity-module-native)
6. [Browser Exam Key / Config Key](#6-browser-exam-key--config-key)
7. [Mật mã: hash, mã hóa file cấu hình](#7-mật-mã-hash-mã-hóa-file-cấu-hình)
8. [Giám sát tiến trình & cửa sổ (ApplicationMonitor)](#8-giám-sát-tiến-trình--cửa-sổ-applicationmonitor)
9. [Hook bàn phím / chuột](#9-hook-bàn-phím--chuột)
10. [Clipboard](#10-clipboard)
11. [Chống chụp màn hình (WindowGuard)](#11-chống-chụp-màn-hình-windowguard)
12. [Kiosk mode & DesktopMonitor](#12-kiosk-mode--desktopmonitor)
13. [Phát hiện máy ảo](#13-phát-hiện-máy-ảo)
14. [Phát hiện Remote Session](#14-phát-hiện-remote-session)
15. [Kiểm soát màn hình (DisplayMonitor)](#15-kiểm-soát-màn-hình-displaymonitor)
16. [System Sentinel (Cursors, Ease of Access, Sticky Keys, Session)](#16-system-sentinel)
17. [Lockdown qua Windows Service](#17-lockdown-qua-windows-service)
18. [Bảo mật IPC](#18-bảo-mật-ipc)
19. [Bộ lọc URL](#19-bộ-lọc-url)
20. [Bảng tra nhanh: hành vi gian lận → cơ chế chặn](#20-bảng-tra-nhanh)
21. [Bảng tra cấu hình](#21-bảng-tra-cấu-hình)
22. [Ghi chú & giới hạn đã biết](#22-ghi-chú--giới-hạn-đã-biết)

---

## 0. Thuật ngữ & quy ước

| Thuật ngữ | Ý nghĩa trong code |
|---|---|
| **Operation** | Một bước có `Perform()` (khởi tạo), `Repeat()` (cấu hình lại khi đổi phiên), `Revert()` (hoàn tác). Trả `OperationResult.Success / Failed / Aborted`. Các bước được xếp vào `OperationSequence` và chạy theo thứ tự; một bước lỗi → các bước trước bị `Revert()` theo thứ tự ngược lại. |
| **Responsibility** | Lớp xử lý sự kiện/tác vụ trong suốt phiên (`Assume(task)`), ví dụ `MonitoringResponsibility`, `IntegrityResponsibility`. |
| **Context.Next / Context.Current** | (Runtime) cấu hình của phiên sắp chạy / phiên đang chạy. |
| **Settings** | Đối tượng cấu hình đã giải mã từ file `.seb` (`AppSettings`). |
| **coordinator** | `ICoordinator`, bảo đảm chỉ có **một** Lock Screen tại một thời điểm (`RequestSessionLock` / `ReleaseSessionLock` / `IsSessionLocked`). |
| **nativeMethods** | `SafeExamBrowser.WindowsApi/NativeMethods.cs`, wrapper các Win32 API (`User32.cs`, `Kernel32.cs`). |

---

## 1. Mô hình tiến trình

```
┌──────────────────────────────┐    named pipe (WCF)    ┌──────────────────────────────┐
│ SafeExamBrowser.exe (Runtime)│◄──────────────────────►│ SafeExamBrowser.Client.exe   │
│ - đọc/giải mã cấu hình       │                        │ - trình duyệt (CefSharp)     │
│ - kiểm tra trước phiên       │                        │ - hook phím/chuột            │
│ - tạo desktop riêng          │                        │ - giám sát process, màn hình │
│ - khởi chạy & canh Client    │                        │ - Lock Screen                │
└──────────────┬───────────────┘                        └──────────────────────────────┘
               │ named pipe
┌──────────────▼───────────────┐
│ SafeExamBrowser.Service.exe  │  Windows Service, quyền SYSTEM
│ - lockdown registry/service  │
│ - tự khôi phục sau crash     │
└──────────────────────────────┘
Native: seb_x64.dll / seb_x86.dll (mã nguồn đóng): integrity, BEK, phát hiện VM/remote
```

Thư mục chính:

| Project | Vai trò bảo mật |
|---|---|
| `SafeExamBrowser.Runtime` | Trình tự kiểm tra trước phiên, kiosk mode, khởi chạy Client |
| `SafeExamBrowser.Client` | Giám sát trong phiên, Lock Screen |
| `SafeExamBrowser.Service` + `SafeExamBrowser.Lockdown` | Khóa chức năng Windows |
| `SafeExamBrowser.Monitoring` | ApplicationMonitor, DisplayMonitor, Keyboard/MouseInterceptor, Clipboard, SystemSentinel, phát hiện VM/Remote |
| `SafeExamBrowser.WindowsApi` | Hook, desktop, process, P/Invoke |
| `SafeExamBrowser.Configuration` | Mật mã, IntegrityModule, KeyGenerator |
| `SafeExamBrowser.Browser` | Bộ lọc URL, header BEK |
| `SafeExamBrowser.UserInterface.Shared` | WindowGuard |
| `SafeExamBrowser.Communication` | IPC host/proxy, xác thực token |

---

## 2. Trình tự khởi động (Operation sequence)

### 2.1 Runtime – bootstrap (`SafeExamBrowser.Runtime/CompositionRoot.cs` ~dòng 101)
1. `I18nOperation`
2. `CommunicationHostOperation(runtimeHost)`: mở pipe host của Runtime
3. **`IntegrityOperation`** (`Operations/Bootstrap/IntegrityOperation.cs`): kiểm toàn vẹn ứng dụng lúc khởi động

### 2.2 Runtime – phiên (`CompositionRoot.cs` ~dòng 161–174). Chạy **theo thứ tự**, lỗi bất kỳ → hủy phiên

| # | Operation | Tác dụng bảo mật |
|---|---|---|
| 1 | `SessionInitializationOperation` | Tạo phiên, sinh `ClientAuthenticationToken` (Guid) |
| 2 | `ConfigurationOperation` | Tải/giải mã `.seb` (mục 7), hỏi mật khẩu cấu hình |
| 3 | `ServerOperation` | Kết nối SEB Server (nếu `SessionMode.Server`) |
| 4 | `VersionRestrictionOperation` | Ép phiên bản SEB tối thiểu/tối đa theo cấu hình |
| 5 | `DisclaimerOperation` | Thông báo/đồng ý |
| 6 | **`RemoteSessionOperation`** | Mục 14 |
| 7 | **`SessionIntegrityOperation`** | Sticky Keys, Cursors, Ease of Access (mục 16) |
| 8 | **`VirtualMachineOperation`** | Mục 13 |
| 9 | **`DisplayMonitorOperation`** | Kiểm số/loại màn hình (mục 15) |
| 10 | **`ServiceOperation`** | Kết nối Service, yêu cầu lockdown (mục 17) |
| 11 | `ClientTerminationOperation` | Tắt Client cũ khi đổi phiên |
| 12 | **`KioskModeOperation`** | Desktop riêng / tắt explorer (mục 12) |
| 13 | **`ClientOperation`** | Khởi chạy Client với token, chờ kết nối (mục 18) |
| 14 | `SessionActivationOperation` | Kích hoạt phiên |

### 2.3 Client (`SafeExamBrowser.Client/CompositionRoot.cs` ~dòng 165–183)

| # | Operation | Tác dụng |
|---|---|---|
| 1 | `I18nOperation` | |
| 2 | `RuntimeConnectionOperation(authenticationToken)` | Kết nối Runtime bằng token nhận từ dòng lệnh |
| 3 | `ConfigurationOperation` | Nhận Settings từ Runtime |
| 4 | **`WindowGuardOperation`** | Bật chống chụp màn hình (mục 11) |
| 5–7 | `UpdateAppConfig`, **`BuildIntegrityModule`**, `BuildPowerSupply` | |
| 8 | `CommunicationHostOperation(clientHost)` | Pipe host của Client |
| 9 | `ClientHostDisconnectionOperation` | Chờ Runtime ngắt kết nối khi tắt |
| 10 | **`KeyboardInterceptorOperation`** | Mục 9 |
| 11 | **`MouseInterceptorOperation`** | Mục 9 |
| 12 | `PermissionOperation` | Quyền mạng/thiết bị |
| 13 | **`ApplicationOperation`** | Diệt app cấm lúc đầu + bật ApplicationMonitor (mục 8) |
| 14 | **`DisplayMonitorOperation`** | Vùng làm việc, hình nền, theo dõi đổi màn hình |
| 15 | `ShellOperation` | Taskbar/Action center của SEB |
| 16 | `BrowserOperation` | Trình duyệt + bộ lọc (mục 19) |
| 17 | `ServerOperation` | SEB Server |
| 18 | `ProctoringOperation` | Proctoring (camera/màn hình) |
| 19 | **`ClipboardOperation`** | Mục 10 |

### 2.4 Service (`SafeExamBrowser.Service/CompositionRoot.cs` ~dòng 59–65)
- Bootstrap: **`RestoreOperation`** (khôi phục backup còn sót), `CommunicationHostOperation`, `ServiceEventCleanupOperation`
- Phiên: `SessionInitializationOperation` → **`LockdownOperation`** → `SessionActivationOperation`

---

## 3. Giám sát trong phiên (Responsibilities)

| Lớp | File | Giám sát |
|---|---|---|
| Client `IntegrityResponsibility` | `SafeExamBrowser.Client/Responsibilities/IntegrityResponsibility.cs` | Timer định kỳ: app/runtime/session integrity (mục 5) |
| Client `MonitoringResponsibility` | `.../MonitoringResponsibility.cs` | Sự kiện từ ApplicationMonitor, DisplayMonitor, SystemSentinel |
| Runtime `IntegrityResponsibility` | `SafeExamBrowser.Runtime/Responsibilities/IntegrityResponsibility.cs` | Runtime integrity định kỳ |
| Client `ServerResponsibility`, `ProctoringResponsibility` | | SEB Server, proctoring |

`MonitoringResponsibility.StartMonitoring()`:
```csharp
sentinel.StartMonitoringSystemEvents();                         // luôn bật
if (!Settings.Security.AllowStickyKeys)      sentinel.StartMonitoringStickyKeys();
if (Settings.Security.VerifyCursorConfiguration) sentinel.StartMonitoringCursors();
if (Settings.Service.IgnoreService)          sentinel.StartMonitoringEaseOfAccess(); // không có Service → Client tự canh
```

---

## 4. Lock Screen – cơ chế phản ứng chung

**File:** `SafeExamBrowser.Client/Responsibilities/ClientResponsibility.cs`

- `ShowLockScreen(message, title, options)`:
  1. `PauseActivators()`: tạm tắt các phím tắt kích hoạt của SEB.
  2. Tạo cửa sổ Lock Screen toàn màn hình và `Show()`.
  3. Nếu `SessionMode.Server`: `SendLockScreenNotification` báo cho SEB Server.
  4. `WaitForLockScreenResolution()`: vòng lặp chờ:
     - `result.Canceled` (bị hủy tự động, ví dụ SEB Server mở khóa) → mở.
     - Có quit password: hash mật khẩu nhập (SHA‑256) và so với `Settings.Security.QuitPasswordHash` (không phân biệt hoa/thường). Sai → MessageBox *Invalid unlock password*, lặp lại.
     - **Không có quit password** → mở ngay.
  5. Đóng, `ResumeActivators()`, báo server `SendLockScreenConfirmation`.
- Lock Screen có thể kèm **options** (ví dụ "Tiếp tục" / "Thoát SEB"). Chọn "Thoát" → `TryRequestShutdown()` gửi `RequestShutdown` cho Runtime.
- `IsValidQuitPassword(password)` dùng cùng cách so sánh cho nút thoát SEB.

---

## 5. Integrity Module (native)

**File:** `SafeExamBrowser.Configuration/Integrity/IntegrityModule.cs`
**Interface:** `SafeExamBrowser.Configuration.Contracts/Integrity/IIntegrityModule.cs`
**DLL:** `seb_x64.dll` (hoặc `seb_x86.dll` khi build với `X86`), gọi qua lớp lồng `Native` (`[DllImport]`).

| Hàm C# | Native | Đầu ra | Logic |
|---|---|---|---|
| `TryVerifyApplicationIntegrity(out bool isValid)` | `VerifyApplicationIntegrity()` | `isValid` | Kiểm binary SEB chưa bị sửa (thực hiện trong native). |
| `TryVerifyRuntimeIntegrity(out RuntimeIntegrityViolation v)` | `VerifyRuntimeBehavior(out details)`, `VerifyRuntimeComponents(out data, out count)` | cờ `None=0`, `Behavior=0b01`, `Components=0b10` | Gộp hai kết quả; chi tiết được log bởi `LogRuntimeBehaviorViolation` (chuỗi) và `LogRuntimeComponentsViolation` (mảng `count` chuỗi tên module). |
| `TryCalculateBrowserExamKey(configKey, salt, out bek)` | `CalculateBrowserExamKey` | chuỗi hex | Xem mục 6. |
| `TryCalculateAppSignatureKey(token, salt, out ask)` | `CalculateAppSignatureKey` | chuỗi | Gửi SEB Server để chứng minh client hợp lệ. |
| `IsVirtualMachine(out manufacturer, out probability)` | `IsVirtualMachine` | bool + hãng + % | Một trong các tín hiệu VM (mục 13). |
| `IsRemoteSession()` | `IsRemoteSession` | bool | Mục 14. |
| `CacheSession / ClearSession / TryVerifySessionIntegrity` | (thuần C#) | | Xem dưới. |

**Quy ước lỗi:** mọi hàm `Try*` bắt `DllNotFoundException` → log *"Integrity module is not available!"* và trả `false`. Bên gọi coi `false` là "không kiểm được" và **bỏ qua**, không khóa.

**Session integrity (phát hiện phiên trước bị cắt ngang):**
- `CacheSession(configKey, startUrl)`: thêm cặp vào danh sách, ghi file cache (`TryWriteSessionCache`) mã hóa AES với `SESSION_DATA_KEY`/`SESSION_DATA_IV` cố định; các mục ngăn cách bởi `"<@|--separator--|@>"`.
- `ClearSession(...)`: xóa cặp khi phiên kết thúc **bình thường**.
- `TryVerifySessionIntegrity(configKey, startUrl, out isValid)`: đọc cache (`TryReadSessionCache`); `isValid = sessions.All(s => s.configurationKey != configKey && s.startUrl != startUrl)`. Còn sót cặp trùng → phiên trước bị kill/crash → **compromised**.

**Phản ứng (Client `IntegrityResponsibility`):**
- `Assume(task)` lên lịch: `ScheduleIntegrityVerification` (app integrity), `StartIntegrityMonitoring` (timer gọi `Timer_Elapsed` → `VerifyRuntimeIntegrity`), `UpdateSessionIntegrity` (cache/clear session), `VerifySessionIntegrity`.
- `HandleApplicationIntegrityStatus(false)` → Lock Screen **không có option** (chỉ mở bằng quit password/server). Nếu đang khóa → thử lại sau 1 phút.
- `HandleRuntimeIntegrityStatus(v)`:
  - `v` có `Behavior` → Lock Screen rồi **`TryRequestShutdown()`**.
  - chỉ `Components` → chỉ log cảnh báo.
- `HandleSessionIntegrityStatus(false)` → cảnh báo/khóa (phiên trước bị cắt ngang).
- Runtime `IntegrityResponsibility`: cùng logic với runtime integrity, chạy trong tiến trình Runtime.

---

## 6. Browser Exam Key / Config Key

**Files:** `SafeExamBrowser.Configuration/Cryptography/KeyGenerator.cs`, `SafeExamBrowser.Browser/Handlers/ResourceHandler.cs`

```
BEK = IntegrityModule.CalculateBrowserExamKey(configKey, hex(salt))
      nếu native lỗi: SHA256(AppConfig.CodeSignatureHash + ProgramBuildVersion + configKey)
      (tính 1 lần trong ComputeBrowserExamKey, có lock, rồi cache; UseCustomBrowserExamKey ghi đè được)

X-SafeExamBrowser-RequestHash   = hex(SHA256(url_bỏ_#fragment + BEK))
X-SafeExamBrowser-ConfigKeyHash = hex(SHA256(url_bỏ_#fragment + configKey))
```

- `ResourceHandler.AppendCustomHeaders(webBrowser, request)` thêm 2 header trên vào request (nếu cấu hình bật gửi key).
- Server thi (LMS/SEB Server) tính lại với URL và key mong đợi. Không khớp → từ chối. Vì hash gắn với URL nên không dùng lại được cho URL khác.
- `KeyGenerator.CalculateAppSignatureKey` → native (mục 5).

---

## 7. Mật mã: hash, mã hóa file cấu hình

**Thư mục:** `SafeExamBrowser.Configuration/Cryptography/`

| Lớp | Logic |
|---|---|
| `HashAlgorithm.GenerateHashFor(string)` | `SHA256Managed` trên UTF‑8 → hex chữ thường. Dùng cho quit password và mật khẩu cấu hình. |
| `PasswordEncryption` | Định dạng RNCryptor v2: header `[VERSION=0x02][OPTIONS=0x01]` + `encSalt(8)` + `authSalt(8)` + `IV(16)` + ciphertext + `HMAC(32)`. Khóa: `Rfc2898DeriveBytes(password, salt, 10000)` → 32 byte cho mỗi khóa. Mã hóa: AES‑256‑CBC, PKCS7. Giải mã: **kiểm HMAC‑SHA256 trước** (`GenerateHmacForDecryption`), sai → `FailForInvalidHmac` (sai mật khẩu hoặc file bị sửa). |
| `PublicKeyEncryption` | RSA với chứng chỉ trong `CertificateStore` (tìm theo hash khóa công khai ghi trong file). Mã hóa theo khối `KeySize/8 − 32`. |
| `PublicKeySymmetricEncryption` | RSA mã hóa một khóa ngẫu nhiên 32 byte; khóa đó dùng `PasswordEncryption` cho dữ liệu. |
| `CertificateStore` | Tra chứng chỉ trong Windows store và trong cấu hình (nhúng chứng chỉ). |

File `.seb` có prefix (`pswd`, `pkhs`, `phsk`, `plnd`…) cho biết kiểu mã hóa; `DataFormats/BinaryParser.cs` chọn lớp giải mã tương ứng, sau đó giải nén gzip và parse XML plist.

---

## 8. Giám sát tiến trình & cửa sổ (ApplicationMonitor)

**Files:**
- `SafeExamBrowser.Monitoring/Applications/ApplicationMonitor.cs`
- `SafeExamBrowser.WindowsApi/Processes/ProcessFactory.cs`, `Process.cs`
- `SafeExamBrowser.Client/Operations/ApplicationOperation.cs`
- Cấu hình: `Settings.Applications.Blacklist`, `.Whitelist`

### 8.1 Thu thập dữ liệu (`ProcessFactory`)
- `GetAllRunning()`: WMI `SELECT ProcessId, Name, ExecutablePath FROM Win32_Process`.
- `OriginalName`: lấy `FileVersionInfo.OriginalFilename` của file exe.
- `TryLoadSignature(path, out sig)`: `X509Certificate.CreateFromSignedFile(path).GetCertHashString()` → **thumbprint** chứng chỉ Authenticode (rỗng nếu không ký).

### 8.2 Quy tắc so khớp
```csharp
// Blacklist: khớp tên HOẶC tên gốc  → đổi tên exe không qua được
sameName || sameOriginalName

// Whitelist: tên VÀ (tên gốc nếu cấu hình) VÀ (thumbprint nếu cấu hình)
sameName && (ignoreOriginalName || sameOriginalName) && (ignoreSignature || sameSignature)

// BelongsToSafeExamBrowser: Name == OriginalName == "SafeExamBrowser(.Client).exe"
//   && (Release) Signature == "ecac9df025f5d208f6190fc4d6f9d329576598c7"
```

### 8.3 Lúc khởi động (`ApplicationOperation.InitializeApplications`)
1. `monitor.Initialize(settings)` → `InitializeProcesses` (chụp danh sách hiện tại), `InitializeBlacklist`, `InitializeWhitelist` → `InitializationResult` gồm `RunningApplications` (cần đóng) và `FailedAutoTerminations`.
2. App blacklist có `AutoTerminate` → `AddForTermination` → `monitor.TryTerminate` ngay.
3. App khác đang chạy → `TryAskForAutomaticApplicationTermination` hỏi người dùng; từ chối/thất bại → `InformAboutFailedApplicationTermination` và **hủy khởi động**.
4. `StartMonitor()` → `monitor.Start()`.

### 8.4 Vòng giám sát
- **`Timer_Elapsed` → `MonitorProcesses()`**: so `running` với `processes` đã biết.
  - Process mới `explorer.exe` → `HandleExplorerStart` → sự kiện **`ExplorerStarted`**.
  - `!IsAllowed(process)` (thuộc blacklist) → `TryTerminate(process)`; thất bại → gom vào `failed`.
  - Thuộc whitelist → `HandleInstanceStart` (gắn vào ứng dụng SEB quản lý).
  - Sau vòng lặp: `failed` không rỗng → sự kiện **`TerminationFailed`**.
- **`MonitorWindows()`** + **`SystemEvent_WindowChanged(handle)`** (hook đổi cửa sổ foreground): cửa sổ `IsVisible && !IsMinimized && !IsAllowed(window)` → `TryHide` (`nativeMethods.HideWindow`) → thất bại thì `Close(window)` (gửi lệnh đóng cửa sổ).
  - `IsAllowed(window)` = process sở hữu là SEB **hoặc** whitelisted (blacklist không liên quan: cửa sổ của app không có trong whitelist cũng bị ẩn).
- `TryGetActiveApplication`: trả thông tin app đang foreground (dùng cho SEB Server/proctoring).

### 8.5 Diệt process (`TryTerminate` + `Process`)
```
for 5 lần: Process.TryClose(500ms) → CloseMainWindow() + WaitForTermination
nếu chưa thoát: for 5 lần: Process.TryKill(500ms) → System.Diagnostics.Process.Kill() + WaitForTermination
```
`WaitForTermination` chờ sự kiện `Exited` (đăng ký trong `InitializeEvent`).

### 8.6 Phản ứng (`MonitoringResponsibility`)
- `ApplicationMonitor_ExplorerStarted` → `explorerShell.Terminate()`, đặt lại vùng làm việc, taskbar, action center.
- `ApplicationMonitor_TerminationFailed(apps)` → Lock Screen liệt kê app, 2 option: **Allow** (tiếp tục) / **Terminate** (thoát SEB). Mở khóa cần quit password (mục 4).

---

## 9. Hook bàn phím / chuột

**Files:** `SafeExamBrowser.WindowsApi/Hooks/KeyboardHook.cs`, `MouseHook.cs`; `SafeExamBrowser.Monitoring/Keyboard/KeyboardInterceptor.cs`, `Mouse/MouseInterceptor.cs`
**Cấu hình:** `Settings.Keyboard.*`, `Settings.Mouse.*`

### 9.1 Cơ chế hook (`KeyboardHook`)
- `Attach()`: `SetWindowsHookEx(WH_KEYBOARD_LL, LowLevelKeyboardProc, GetModuleHandle(mainModule), 0)`. Hook toàn hệ thống, chạy trên thread có message loop (do `NativeMethods.RegisterKeyboardHook` tạo).
- `LowLevelKeyboardProc(nCode, wParam, lParam)`:
  - Đọc `KBDLLHOOKSTRUCT`, xác định `KeyState` (`WM_KEYDOWN/WM_SYSKEYDOWN` → Pressed, `*UP` → Released).
  - `GetModifiers`: tự theo dõi Ctrl/Alt (`TrackCtrlAndAlt`; reset khi Ctrl+Alt+Del) + cờ `LLKHF_ALTDOWN`; **`LLKHF_INJECTED` hoặc `LLKHF_LOWER_IL_INJECTED` → `KeyModifier.Injected`**.
  - `callback(...) == true` → `return 1` (**nuốt phím**, không gọi `CallNextHookEx`); ngược lại chuyển tiếp.
- `Detach()`: `UnhookWindowsHookEx`.

### 9.2 Quy tắc chặn (`KeyboardInterceptor.KeyboardHookCallback`)
| Luôn chặn | Chặn nếu cấu hình không cho phép |
|---|---|
| `Apps` (menu), `Alt+Space`, `Alt+Tab` | `Esc` (không modifier) `AllowEsc`; `F1..F12` `AllowF1..F12`; `LWin/RWin` `AllowSystemKey`; `PrintScreen` `AllowPrintScreen`; `Alt+Esc` `AllowAltEsc`; `Alt+F4` `AllowAltF4`; `Ctrl+C/V/X` `AllowCtrlC/V/X`; `Ctrl+Esc` `AllowCtrlEsc`; **phím injected** `AllowInjected` |

Khi chặn → `Log(...)` ghi tên phím/modifier/trạng thái. **Không lưu nội dung gõ** (không phải keylogger). Ctrl+Alt+Del không chặn được bằng hook; nó được xử lý bằng lockdown (mục 17).

### 9.3 Chuột (`MouseInterceptor.MouseHookCallback`)
- Luôn chặn nút `Auxiliary` (X1/X2); chặn `Middle` nếu `!AllowMiddleButton`, `Right` nếu `!AllowRightButton`.

---

## 10. Clipboard

**File:** `SafeExamBrowser.Monitoring/Clipboard.cs`; **Operation:** `Client/Operations/ClipboardOperation.cs`; **Cấu hình:** `Settings.Security.ClipboardPolicy` (`Allow`, `Block`, `Isolated`)

- `Initialize(policy)`: `nativeMethods.EmptyClipboard()`; nếu `policy != Allow` → timer (mặc định **50 ms**) → `Timer_Elapsed` gọi `EmptyClipboard()` liên tục.
- `Terminate()`: xóa clipboard lần cuối, dừng timer.
- Với `Isolated`, trình duyệt dùng clipboard nội bộ (trong `SafeExamBrowser.Browser`) để copy/paste giữa các trang SEB; dữ liệu từ ứng dụng ngoài không vào được vì clipboard hệ thống luôn bị xóa.

---

## 11. Chống chụp màn hình (WindowGuard)

**File:** `SafeExamBrowser.UserInterface.Shared/WindowGuard.cs`; **Operation:** `Client/Operations/WindowGuardOperation.cs`

- `Register(object)`: mọi cửa sổ WPF của SEB được đăng ký (đưa vào `ConcurrentStack` cache).
- `Activate()`: với mọi cửa sổ đã đăng ký và đăng ký về sau → `Guard(window)` → `window.ExcludeFromCapture()` = `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`. `Triage` xử lý cửa sổ chưa có handle (đợi `SourceInitialized`).
- Kết quả: ứng dụng chụp/quay/chia sẻ màn hình (BitBlt, Desktop Duplication, Graphics Capture, OBS, Zoom, Teams…) chỉ nhận vùng trống/đen ở vị trí cửa sổ SEB.
- `Deactivate()`: tắt cơ chế (khi cấu hình cho phép chụp màn hình).
- Bổ sung: `PrintScreen` bị chặn ở mục 9.

---

## 12. Kiosk mode & DesktopMonitor

**Files:** `SafeExamBrowser.Runtime/Operations/Session/KioskModeOperation.cs`, `SafeExamBrowser.WindowsApi/Desktops/*`, `SafeExamBrowser.WindowsApi/ExplorerShell.cs`
**Cấu hình:** `Settings.Security.KioskMode` = `None` | `CreateNewDesktop` | `DisableExplorerShell`

### 12.1 `CreateNewDesktop`
`CreateCustomDesktop()`:
1. `originalDesktop = desktopFactory.GetCurrent()`
2. `customDesktop = desktopFactory.CreateRandom()`: `CreateDesktop` với tên ngẫu nhiên
3. `customDesktop.Activate()`: `SwitchDesktop`
4. `processFactory.StartupDesktop = customDesktop`: Client sẽ được `CreateProcess` với `STARTUPINFO.lpDesktop` = desktop này
5. `desktopMonitor.Start(customDesktop)`

Hiệu quả: cửa sổ ứng dụng trên desktop gốc không hiển thị/không nhận input; phím tắt chuyển cửa sổ không thấy app ngoài.
`CloseCustomDesktop()`: dừng monitor, kích hoạt lại desktop gốc, `customDesktop.Close()`.

### 12.2 `DisableExplorerShell`
`TerminateExplorerShell()`: `explorerShell.HideAllWindows()` rồi `Terminate()` (tắt explorer.exe → mất taskbar, Start, Win+E…). `RestartExplorerShell()` khi hoàn tác. Trong phiên, explorer chạy lại → mục 8.6 tắt nó lần nữa.

### 12.3 `DesktopMonitor` (`WindowsApi/Desktops/DesktopMonitor.cs`)
- Timer (không auto‑reset, tự khởi động lại) → `Timer_Elapsed`:
  - `OpenInputDesktop` + `GetUserObjectInformation(UOI_NAME)` lấy tên desktop đang nhận input.
  - Khác `desktop.Name` → log *"Detected desktop switch to '…'"* và `desktop.Activate()` chuyển lại ngay.
  - Desktop hệ thống (Winlogon/UAC) không mở được bằng `OpenInputDesktop` (handle = 0) → bỏ qua lượt đó.

### 12.4 `Repeat()`
Khi đổi phiên: nếu mode giữ nguyên thì không làm gì; ngược lại hoàn tác mode cũ rồi áp mode mới.

---

## 13. Phát hiện máy ảo

**Files:** `SafeExamBrowser.Monitoring/VirtualMachineDetector.cs`, `SafeExamBrowser.Runtime/Operations/Session/VirtualMachineOperation.cs`
**Cấu hình:** `Settings.Security.VirtualMachinePolicy` (`Allow` | `Deny`)

`VirtualMachineOperation.ValidatePolicy()` (chạy ở cả `Perform` và `Repeat`): nếu `Deny && detector.IsVirtualMachine()` → `OperationResult.Aborted` + MessageBox *VirtualMachineNotAllowed*.

`IsVirtualMachine()` = **OR** của các kiểm tra sau:

| Hàm | Dữ liệu | Điều kiện là VM |
|---|---|---|
| `HasNoSystemHardware()` | WMI: `CIM_Memory`, `CIM_NumericSensor`, `CIM_Sensor`, `CIM_TemperatureSensor`, `CIM_VoltageSensor`, `Win32_CacheMemory`, `Win32_Fan`, `Win32_VoltageProbe` | Không truy vấn nào trả về bản ghi (lỗi WMI → coi là **không có** phần cứng, tức là VM) |
| `HasVirtualDevice()` | `systemInfo.PlugAndPlayDeviceIds` | Chứa `PROD_VIRTUAL`, `HYPER_V`, `qemu`, `ven_1af4`, `ven_1b36`, `subsys_11001af4`, `VEN_VBOX`, `vid_80ee`, `PROD_VMWARE`, `VEN_VMWARE`, `VMWARE_IDE` **và** không chứa `PROD_VIRTUAL_DISK`/`PROD_VIRTUAL_DVD` |
| `HasVirtualMacAddress()` | `systemInfo.MacAddress` | Bắt đầu bằng `000000000000`, `525400` (QEMU/KVM), `080027` (VirtualBox) |
| `IsVirtualCpu()` | `systemInfo.CpuName` | Chứa `" kvm "` |
| `IsVirtualSystem(bios, manufacturer, model)` | WMI BIOS/ComputerSystem | BIOS chứa `hyper-v`/`virtualbox`/`vmware`/`ovmf`/`edk ii unknown`; hãng `microsoft corporation` (trừ model `surface`), `parallels software`, `qemu`, `vmware`; model `virtualbox` |
| `IsVirtualRegistry()` → `HasLocalVirtualMachineDeviceCache()` | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\TaskFlow\DeviceCache\*` | Mục có `DeviceName == %COMPUTERNAME%` và `DeviceMake/DeviceModel` thỏa `IsVirtualSystem` (dữ liệu Windows tự ghi, khó giả mạo cùng lúc với WMI) |
| `integrityModule.IsVirtualMachine(out m, out p)` | native | Native quyết định; log kèm hãng và % |

---

## 14. Phát hiện Remote Session

**Files:** `SafeExamBrowser.Monitoring/RemoteSessionDetector.cs`, `Runtime/Operations/Session/RemoteSessionOperation.cs`
- `RemoteSessionDetector.IsRemoteSession()` → `integrityModule.IsRemoteSession()` (native).
- `ValidatePolicy()`: `Settings.Service.DisableRemoteConnections && IsRemoteSession()` → `Aborted` + MessageBox *RemoteSessionNotAllowed*.
- Trong phiên: `RemoteConnectionConfiguration` (mục 17) chặn kết nối RDP mới; `SessionSwitch` (mục 16) bắt sự kiện remote connect.

---

## 15. Kiểm soát màn hình (DisplayMonitor)

**Files:** `SafeExamBrowser.Monitoring/Display/DisplayMonitor.cs`, `Display.cs`; `Runtime/Operations/Session/DisplayMonitorOperation.cs`; `Client/Operations/DisplayMonitorOperation.cs`
**Cấu hình:** `Settings.Display.AllowedDisplays`, `.InternalDisplayOnly`, `.IgnoreError`

- `TryLoadDisplays(out displays)`: WMI namespace `Root\WMI`:
  - `WmiMonitorBasicDisplayParams` → danh sách màn hình, trạng thái `IsActive`.
  - `WmiMonitorConnectionParams` → `VideoOutputTechnology` theo `InstanceName`.
  - `Display.IsInternal` = `Technology == Internal || Technology == DisplayPortEmbedded` (màn hình laptop). HDMI, DP, DVI, VGA, Miracast… là external.
- `ValidateConfiguration(settings)`:
  ```
  IsAllowed = (activeCount <= AllowedDisplays) && (!InternalDisplayOnly || all active IsInternal)
  Không đọc được WMI → IsAllowed = IgnoreError
  ```
- Runtime `DisplayMonitorOperation`: không hợp lệ → hủy phiên, báo số màn hình.
- Client `DisplayMonitorOperation`: `InitializePrimaryDisplay(taskbarHeight)` (đặt work area `SPI_SETWORKAREA` trừ taskbar SEB; `InitializeWallpaper` bỏ hình nền), `StartMonitoringDisplayChanges` (đăng ký `SystemEvents.DisplaySettingsChanged`). `Revert` → `ResetPrimaryDisplay`.
- Trong phiên: `MonitoringResponsibility.DisplayMonitor_DisplaySettingsChanged` → đặt lại bố cục rồi `ValidateConfiguration`; không hợp lệ → Lock Screen (option **Continue** / **Terminate**).

---

## 16. System Sentinel

**Files:** `SafeExamBrowser.Monitoring/System/SystemSentinel.cs` (facade), `System/Components/{Cursors,EaseOfAccess,StickyKeys,SystemEvents}.cs`; `SafeExamBrowser.SystemComponents/Registry/Registry.cs`

### 16.1 Cơ chế theo dõi registry (`Registry`)
- `StartMonitoring(key, name)`: lưu giá trị hiện tại vào danh sách theo dõi; bật timer **1 giây**.
- `Timer_Elapsed`: đọc lại từng giá trị; khác giá trị cũ → sự kiện `ValueChanged(key, name, old, new)`.
- `StopMonitoring(key, name)`: bỏ theo dõi.

### 16.2 Cursors (`Cursors.cs`)
- Khóa: `HKCU\Control Panel\Cursors`. Đường dẫn hợp lệ: bắt đầu bằng `%SystemRoot%\Cursors\` hoặc `%LocalAppData%\Microsoft\Windows\Cursors\`, hoặc rỗng, hoặc giá trị không phải chuỗi.
- `Verify()`: mọi giá trị đều hợp lệ thì OK; ngược lại log *"Cursor configuration is compromised"*. Mục đích: chặn con trỏ tùy biến chứa nội dung (ảnh .cur/.ani giấu ghi chú).
- `StartMonitoring()`: theo dõi từng giá trị; thay đổi → `HandleCursorChange` → sự kiện `CursorChanged(args)`. Nếu handler đặt `args.Allow = true` → ngừng theo dõi giá trị đó (tránh khóa lặp lại).
- Trước phiên: `SessionIntegrityOperation.VerifyCursors()` (chỉ khi `Settings.Security.VerifyCursorConfiguration`); sai → phiên **Failed**.
- Trong phiên: `Sentinel_CursorChanged` → Lock Screen (Continue/Terminate).

### 16.3 Ease of Access (`EaseOfAccess.cs`)
- Khóa: `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\Utilman.exe`, giá trị `Debugger`.
- Lý do: nếu đặt `Debugger`, bấm nút Ease of Access hoặc Win+U (kể cả ở màn hình khóa/secure desktop) sẽ chạy chương trình tùy ý thay `utilman.exe`.
- `Verify()`: không tồn tại hoặc chuỗi rỗng → OK; ngược lại *compromised*.
- `SessionIntegrityOperation.VerifyEaseOfAccess()`: nếu sai nhưng có dùng Service (`IgnoreService == false` ở phiên hiện tại hoặc kế tiếp) → vẫn **chấp nhận**, vì Service sẽ ghi đè qua `EaseOfAccessConfiguration` (mục 17). Chỉ fail khi không có Service.
- Trong phiên: chỉ theo dõi khi `IgnoreService` → `Sentinel_EaseOfAccessChanged` → Lock Screen.

### 16.4 Sticky Keys (`StickyKeys.cs`)
- Dùng `SystemParametersInfo(SPI_GETSTICKYKEYS / SPI_SETSTICKYKEYS)` qua `nativeMethods`.
- `Disable()`: lưu trạng thái gốc, tắt Sticky Keys và phím tắt (nhấn Shift 5 lần). `Enable()`, `Revert()` (khôi phục trạng thái gốc).
- `StartMonitoring()`: timer kiểm tra; bị bật lại (`IsEnabled || IsHotkeyActive`) → `StickyKeysChanged` (và tắt lại).
- Trước phiên: `SessionIntegrityOperation.InitializeStickyKeys()` = `Revert` + (nếu `!AllowStickyKeys`) `Disable`. `Revert()` của operation khôi phục khi kết thúc.
- Trong phiên: `Sentinel_StickyKeysChanged` → Lock Screen.

### 16.5 System events (`SystemEvents.cs`)
- Đăng ký `Microsoft.Win32.SystemEvents.SessionSwitch` → `SessionChanged(reason)` (`SessionLock`, `SessionUnlock`, `ConsoleConnect/Disconnect`, `RemoteConnect/Disconnect`, `SessionLogon/Logoff`…).
- `MonitoringResponsibility.Sentinel_SessionChanged`:
  ```
  allowed  = !IgnoreService && (!DisableUserLock || !DisableUserSwitch)   // người dùng được phép lock/switch
  disabled = Settings.Security.DisableSessionChangeLockScreen
  ignore   = IgnoreService && reason ∈ {SessionLock, SessionUnlock}
  nếu allowed || disabled || ignore → bỏ qua
  ngược lại → Lock Screen (Continue/Terminate)
  ```

---

## 17. Lockdown qua Windows Service

**Projects:** `SafeExamBrowser.Service`, `SafeExamBrowser.Lockdown`
**Cấu hình:** `Settings.Service.*` (`Policy` = `Mandatory | Optional | Warn`, `IgnoreService`, `DisableTaskManager`, `DisableUserLock`, `DisableUserSwitch`, `DisableSignout`, `DisablePasswordChange`, `DisablePowerOptions`, `DisableNetworkOptions`, `DisableEaseOfAccessOptions`, `DisableRemoteConnections`, `DisableChromeNotifications`, `DisableVmwareOverlay`, `DisableWindowsUpdate`, `SetVmwareConfiguration`…)

### 17.1 Runtime `ServiceOperation`
- `IgnoreService()` true → bỏ qua Service.
- Ngược lại `TryInitializeConnection()` tới pipe của Service. Không kết nối được:
  - `Mandatory` → hủy phiên;
  - `Warn` → MessageBox cảnh báo, tiếp tục;
  - `Optional` → tiếp tục.
- Gửi `StartSession` (kèm Settings, user SID/name) → Service chạy chuỗi phiên; chờ sự kiện `SessionStarted` (timeout 30 s).

### 17.2 Feature configurations (`Lockdown/FeatureConfigurations/`)
Mỗi lớp implement `IFeatureConfiguration`: `Initialize`, `DisableFeature`, `EnableFeature`, `GetStatus` (`Disabled|Enabled|Undefined`), `Restore`.

| Lớp | Hive | Giá trị registry chính / hành động |
|---|---|---|
| `TaskManagerConfiguration` | HKU\{SID} | `Policies\System\DisableTaskMgr = 1` |
| `LockWorkstationConfiguration` | HKU | `Policies\System\DisableLockWorkstation = 1` |
| `SignoutConfiguration` | HKU | `Policies\Explorer\NoLogoff = 1`… |
| `ChangePasswordConfiguration` | HKU | `Policies\System\DisableChangePassword = 1` |
| `UserPowerOptionsConfiguration` | HKU | `Policies\Explorer\NoClose = 1` |
| `FindPrinterConfiguration` | HKU | `NoAddPrinter`/`NoFind…` |
| `ChromeNotificationConfiguration` | HKU | Chặn thông báo Chrome |
| `VmwareOverlayConfiguration` | HKU | Tắt overlay VMware Horizon |
| `SwitchUserConfiguration` | HKLM | `HideFastUserSwitching = 1` |
| `MachinePowerOptionsConfiguration` | HKLM | Ẩn nút nguồn trên màn hình Ctrl+Alt+Del |
| `NetworkOptionsConfiguration` | HKLM | Ẩn nút mạng ở màn hình đăng nhập/khóa |
| `EaseOfAccessConfiguration` | HKLM | Đặt `Utilman.exe\Debugger` = rỗng (vô hiệu tấn công mục 16.3) |
| `RemoteConnectionConfiguration` | HKLM | `fDenyTSConnections = 1` |
| `WindowsUpdateConfiguration` | Service | Dừng & disable `wuauserv` |

Các giá trị chính xác nằm trong từng file dưới `RegistryConfigurations/` (thuộc tính `Items` liệt kê key/value/giá trị disable/enable).

### 17.3 Luồng phiên của Service
- `LockdownOperation.Perform()`:
  1. Tạo danh sách configuration qua `FeatureConfigurationFactory` theo Settings.
  2. Với mỗi cái: `Initialize()` → **`FeatureConfigurationBackup.Save(configuration)`** (ghi file backup trạng thái gốc) → `DisableFeature()`/`EnableFeature()`.
  3. `featureMonitor.Observe(configuration, statusMongMuốn)` → `featureMonitor.Start()`.
- **`FeatureConfigurationMonitor.Monitor()`** (vòng lặp `Task.Delay(timeout_ms)`): `Enforce(cfg, status)`: `cfg.GetStatus() != status` → log cảnh báo + `DisableFeature()`/`EnableFeature()` lại. Người dùng sửa registry (regedit, gpedit) sẽ bị ghi đè trong vài giây.
- `LockdownOperation.Revert()`: `featureMonitor.Reset()`, `Restore()` từng configuration, xóa khỏi backup.

### 17.4 Tự phục hồi
- Bootstrap `RestoreOperation`: khi Service khởi động (ví dụ sau crash/mất điện) → còn backup thì khôi phục.
- **`AutoRestoreMechanism`** (`Lockdown/AutoRestoreMechanism.cs`): chạy nền khi không có phiên; `AutoRestore()` lặp `TryRestoreAll(backup.GetAllConfigurations())`; cấu hình thuộc user chưa đăng nhập → thử lại sau; thành công → xóa khỏi backup; `SystemConfigurationUpdate` có thể được gọi để cập nhật policy.

---

## 18. Bảo mật IPC

**Files:** `SafeExamBrowser.Communication/Hosts/BaseHost.cs`, `Proxies/BaseProxy.cs`; `Runtime/Communication/RuntimeHost.cs`; `Client/Communication/ClientHost.cs`; `Runtime/Operations/Session/ClientOperation.cs`

1. **Authentication (startup) token**
   - Runtime: `Context.Next.ClientAuthenticationToken = Guid.NewGuid()` (khi tạo phiên).
   - `ClientOperation`: `runtimeHost.AuthenticationToken = token`; `processFactory.StartNew(clientExe, logFile, logLevel, runtimeHostUri, token.ToString("D"), uiMode)` (truyền token qua dòng lệnh, chạy trên desktop kiosk).
   - `RuntimeHost.OnConnect(token)`: chấp nhận khi `AuthenticationToken.HasValue && AuthenticationToken == token`. Sau khi Client kết nối, Runtime reset `AuthenticationToken = default` (token dùng một lần).
   - Chiều ngược lại: Runtime `ClientProxy.Connect(token)` → `ClientHost.OnConnect` so `AuthenticationToken == token`.
2. **Communication token**
   - `BaseHost.Connect(token)`: được chấp nhận → sinh `communicationToken = Guid.NewGuid()`, trả trong response, thêm vào danh sách.
   - `Send(message)` / `Disconnect(message)`: chỉ xử lý nếu `IsAuthorized(message.CommunicationToken)` (token nằm trong danh sách); disconnect → xóa token.
3. **Giám sát Client**: Runtime theo dõi sự kiện `Exited` của tiến trình Client và `ClientDisconnected`; Client chết bất thường → Runtime báo lỗi, kết thúc phiên (`ClientTerminationOperation`, `ClientResponsibility` của Runtime). Session cache (mục 5) đánh dấu phiên bị cắt ngang.

---

## 19. Bộ lọc URL

**Files:** `SafeExamBrowser.Browser/Filters/RequestFilter.cs`, `RuleFactory.cs`, `Rules/RegexRule.cs`, `Rules/SimplifiedRule.cs`; `Browser/Handlers/ResourceHandler.cs`, `RequestHandler.cs`
**Cấu hình:** `Settings.Browser.Filter.ProcessMainRequests`, `.ProcessContentRequests`, `.Rules` (mỗi rule: `Type = Regex|Simplified`, `Expression`, `Result = Allow|Block`)

- `RequestFilter.Load(rule)`: phân rule vào `blockRules` hoặc `allowRules`.
- `Process(request)`: **block trước** (khớp → `Block`), rồi allow (khớp → `Allow`), không khớp → `Default` (mặc định **`Block`**).
- `RegexRule.IsMatch`: `Regex.IsMatch(url, expr, IgnoreCase)`.
- `SimplifiedRule`: parse biểu thức kiểu `scheme://user@*.host.com:port/path?query#frag` (`*` → `.*`) thành regex riêng cho từng phần; `IsMatch` yêu cầu mọi phần có cấu hình đều khớp (`host` bắt buộc).
- `ResourceHandler.Block(request)`: áp filter cho main frame/sub‑resource theo cấu hình; bị chặn → trả trang thông báo (main) hoặc hủy request (content).

---

## 20. Bảng tra nhanh

| Hành vi gian lận | Cơ chế chặn | Mục |
|---|---|---|
| Mở app khác (Word, Discord, ChatGPT desktop…) | Blacklist kill; cửa sổ ngoài whitelist bị ẩn/đóng; desktop riêng | 8, 12 |
| Đổi tên exe để lách blacklist | So `OriginalFilename` + chữ ký | 8.2 |
| Alt+Tab, Win, Ctrl+Esc | Keyboard hook | 9 |
| Macro/AutoHotkey/remote gửi phím | Cờ `LLKHF_INJECTED` | 9.1 |
| Copy đáp án từ ngoài | Xóa clipboard mỗi 50 ms | 10 |
| Chụp/quay/chia sẻ màn hình | `WDA_EXCLUDEFROMCAPTURE`, chặn PrintScreen | 11 |
| Màn hình thứ 2 / chiếu cho người khác | DisplayMonitor | 15 |
| Chạy SEB trong VM, gian lận ở host | VirtualMachineDetector | 13 |
| Người khác điều khiển qua RDP | RemoteSession + `fDenyTSConnections` | 14, 17 |
| Task Manager để kill SEB | `DisableTaskMgr` + Enforce | 17 |
| Kill SEB rồi mở lại | Session cache phát hiện phiên bị cắt | 5 |
| Sửa/patch binary SEB, inject DLL | Native app/runtime integrity | 5 |
| Dùng trình duyệt giả SEB truy cập đề | BEK/Config Key hash theo URL | 6 |
| Sửa file `.seb` | HMAC/RSA, Config Key thay đổi | 6, 7 |
| Truy cập web ngoài | URL filter | 19 |
| Con trỏ chứa ghi chú | Cursors verify | 16.2 |
| Utilman/Win+U mở cmd | Ease of Access verify + ghi đè | 16.3, 17 |
| Chuyển user / khóa máy | Lockdown + SessionSwitch → Lock Screen | 16.5, 17 |
| Chuyển sang desktop khác | DesktopMonitor | 12.3 |
| Tự mở lại explorer | ExplorerStarted → terminate | 8.6 |

---

## 21. Bảng tra cấu hình

| Cấu hình | Ảnh hưởng |
|---|---|
| `Security.KioskMode` | Mục 12 |
| `Security.VirtualMachinePolicy` | Mục 13 |
| `Security.ClipboardPolicy` | Mục 10 |
| `Security.QuitPasswordHash` | Mở Lock Screen / thoát SEB |
| `Security.AllowStickyKeys` | Mục 16.4 |
| `Security.VerifyCursorConfiguration` | Mục 16.2 |
| `Security.DisableSessionChangeLockScreen` | Mục 16.5 |
| `Service.Policy`, `Service.IgnoreService`, `Service.Disable*` | Mục 17 |
| `Service.DisableRemoteConnections` | Mục 14 |
| `Display.AllowedDisplays`, `InternalDisplayOnly`, `IgnoreError` | Mục 15 |
| `Keyboard.Allow*`, `Mouse.Allow*` | Mục 9 |
| `Applications.Blacklist/Whitelist` (`ExecutableName`, `OriginalName`, `Signature`, `AutoTerminate`) | Mục 8 |
| `Browser.Filter.*` | Mục 19 |
| `SessionMode` (`Normal`/`Server`) | Báo Lock Screen về SEB Server, App Signature Key |

---

## 22. Ghi chú & giới hạn đã biết

1. **Phần quan trọng nằm trong native**: integrity, BEK, phát hiện VM/remote mức thấp nằm trong `seb_x64.dll` (mã nguồn đóng). Tài liệu chỉ mô tả hợp đồng vào/ra. Thiếu DLL → các kiểm tra này **bị bỏ qua có log**, không khóa.
2. **Mức phản ứng khác nhau**: app integrity → khóa không option; runtime behavior → khóa + thoát; runtime components → chỉ log; display/cursor/sticky keys/session/termination failure → Lock Screen có option Continue/Terminate. Mọi Lock Screen cần quit password nếu có (không có quit password → mở ngay).
3. **Ease of Access** chỉ được Client tự theo dõi khi `IgnoreService`; khi có Service thì dựa vào `EaseOfAccessConfiguration` + Enforce.
4. **Ctrl+Alt+Del** không chặn được bằng hook; SEB giảm rủi ro bằng cách ẩn các tùy chọn trên màn hình đó (mục 17) và theo dõi đổi desktop/session.
5. `KeyGenerator` trong repo này có một số nhánh `if/else` rỗng (log đã bị bỏ); logic tính key không đổi.
6. Các mức thời gian: ApplicationMonitor/Clipboard/Registry/Desktop dùng timer riêng (Clipboard 50 ms, Registry 1 s; các timer khác xem constructor và `CompositionRoot`).
