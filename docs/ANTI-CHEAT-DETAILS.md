# Giải thích chi tiết các hàm bảo mật – Safe Exam Browser (Windows)

Bổ sung cho [ANTI-CHEAT-MECHANISMS.md](ANTI-CHEAT-MECHANISMS.md). Tài liệu này mô tả **cách từng hàm hoạt động** dựa trên mã nguồn hiện tại.

---

## 1. Integrity Module (`SafeExamBrowser.Configuration/Integrity/IntegrityModule.cs`)

Lớp C# chỉ là wrapper P/Invoke gọi vào thư viện native **`seb_x64.dll` / `seb_x86.dll`** (mã nguồn đóng). Các hàm native:

| Native | Wrapper | Cách hoạt động |
|---|---|---|
| `VerifyApplicationIntegrity()` | `TryVerifyApplicationIntegrity(out isValid)` | Native kiểm tra các file của SEB chưa bị sửa. Kết quả trả về là `bool`. Nếu DLL không tồn tại → bắt `DllNotFoundException`, log *"Integrity module is not available!"* và trả `success = false` (lúc đó việc kiểm tra bị **bỏ qua**, không khóa). |
| `VerifyRuntimeBehavior(out details)`, `VerifyRuntimeComponents(out data, out count)` | `TryVerifyRuntimeIntegrity(out violations)` | Gộp kết quả thành cờ `RuntimeIntegrityViolation`: `Behavior = 0b01` (hành vi bất thường), `Components = 0b10` (thành phần/module lạ trong process). Chi tiết được log qua `LogRuntimeBehaviorViolation` / `LogRuntimeComponentsViolation`. |
| `CalculateBrowserExamKey(configKey, salt)` | `TryCalculateBrowserExamKey` | Tính Browser Exam Key (BEK) từ native (gồm thông tin binary + cấu hình). |
| `CalculateAppSignatureKey(token, salt)` | `TryCalculateAppSignatureKey` | Tính App Signature Key cho SEB Server, dựa trên connection token. |
| `IsVirtualMachine(out manufacturer, out probability)` | `IsVirtualMachine` | Phát hiện VM ở mức native, trả kèm hãng & xác suất (%). |
| `IsRemoteSession()` | `IsRemoteSession` | Phát hiện phiên Remote Desktop. |

**Session integrity** (`CacheSession`, `ClearSession`, `TryVerifySessionIntegrity`):
- Khi phiên thi bắt đầu, cặp `(configurationKey, startUrl)` được ghi vào file cache, mã hóa AES với key/IV cố định trong code; khi kết thúc bình thường thì xóa.
- Lần khởi động sau, `TryVerifySessionIntegrity` đọc cache: nếu cấu hình/URL đang dùng **đã có trong cache** → nghĩa là phiên trước bị kết thúc bất thường (kill, tắt máy) → `isValid = false`.

### Phản ứng khi vi phạm (`SafeExamBrowser.Client/Responsibilities/IntegrityResponsibility.cs`)
- Timer định kỳ gọi `VerifyApplicationIntegrity`, `VerifyRuntimeIntegrity`, `VerifySessionIntegrity`.
- `HandleApplicationIntegrityStatus(false)` → `coordinator.RequestSessionLock()` rồi hiện **Lock Screen** (không có tùy chọn mở khóa). Nếu đang khóa sẵn → thử lại sau 1 phút.
- `HandleRuntimeIntegrityStatus`: nếu có cờ `Behavior` → hiện Lock Screen rồi **`TryRequestShutdown()`** (thoát SEB). Chỉ có `Components` → chỉ ghi log cảnh báo.
- Runtime cũng có `IntegrityResponsibility` riêng, chạy song song.

---

## 2. Browser Exam Key & Config Key (`Configuration/Cryptography/KeyGenerator.cs`, `Browser/Handlers/ResourceHandler.cs`)

```
BEK            = native CalculateBrowserExamKey(configKey, salt)
                 (dự phòng: SHA256(CodeSignatureHash + ProgramBuildVersion + configKey))
RequestHash    = SHA256(url_không_có_#fragment + BEK)
ConfigKeyHash  = SHA256(url_không_có_#fragment + configKey)
```

- `ComputeBrowserExamKey` tính BEK **một lần** (có `lock`) rồi cache.
- `ResourceHandler.AppendCustomHeaders` gắn mỗi request 2 header `X-SafeExamBrowser-RequestHash` và `X-SafeExamBrowser-ConfigKeyHash`.
- Server (Moodle, SEB Server…) tự tính lại hash với URL và key mong đợi; không khớp → từ chối. Vì hash phụ thuộc URL, header của trang này không dùng lại được cho trang khác.
- JavaScript API (`SafeExamBrowser.security.browserExamKey/configKey`) cung cấp giá trị tương tự cho trang web.

---

## 3. Mã hóa cấu hình & mật khẩu (`Configuration/Cryptography/*`)

| Lớp | Cách hoạt động |
|---|---|
| `HashAlgorithm.GenerateHashFor` | SHA‑256 (UTF‑8) → hex chữ thường. Dùng cho quit password, admin password. |
| `ClientResponsibility.IsValidQuitPassword` | Hash mật khẩu người dùng nhập, so sánh (không phân biệt hoa/thường) với `Settings.Security.QuitPasswordHash`. Đúng mới cho thoát SEB / mở Lock Screen. |
| `PasswordEncryption` | Định dạng RNCryptor v2: PBKDF2 (`Rfc2898DeriveBytes`, 10 000 vòng, salt 8 byte) sinh 2 khóa 256‑bit → **AES‑256‑CBC** để mã hóa + **HMAC‑SHA256** để xác thực. `GenerateHmacForDecryption` kiểm HMAC **trước** khi giải mã; sai → `FailForInvalidHmac` (file .seb bị sửa hoặc sai mật khẩu). |
| `PublicKeyEncryption` | Mã hóa RSA bằng chứng chỉ trong `CertificateStore` (file .seb chỉ mở được trên máy có private key). |
| `PublicKeySymmetricEncryption` | Lai: RSA mã hóa một khóa ngẫu nhiên 32 byte, khóa đó dùng với `PasswordEncryption` cho dữ liệu. |

---

## 4. Giám sát tiến trình & cửa sổ (`Monitoring/Applications/ApplicationMonitor.cs`)

### Thu thập thông tin tiến trình (`WindowsApi/Processes/ProcessFactory.cs`)
- WMI: `SELECT ProcessId, Name, ExecutablePath FROM Win32_Process`.
- `OriginalName` lấy từ VersionInfo (OriginalFilename) trong file exe.
- `TryLoadSignature`: `X509Certificate.CreateFromSignedFile(path).GetCertHashString()` → thumbprint chứng chỉ ký số Authenticode.

### Nhận diện ứng dụng
- **Blacklist** (`BelongsToApplication(BlacklistApplication)`): khớp nếu `Name` **hoặc** `OriginalName` trùng → đổi tên file exe không qua được vì OriginalFilename vẫn giữ nguyên.
- **Whitelist**: khớp khi `Name` trùng **và** (nếu cấu hình có) `OriginalName` trùng **và** thumbprint chữ ký trùng.
- **`BelongsToSafeExamBrowser`**: tên + OriginalName là `SafeExamBrowser(.Client).exe` và (bản Release) thumbprint = `ecac9df025f5d208f6190fc4d6f9d329576598c7`.

### Vòng giám sát
- `MonitorProcesses` (timer): so danh sách đang chạy với danh sách cũ để tìm process **mới**:
  - `explorer.exe` → `HandleExplorerStart` → sự kiện `ExplorerStarted` (Client sẽ tắt lại shell).
  - Không được phép (`!IsAllowed`) → `TryTerminate`; thất bại → sự kiện `TerminationFailed`.
  - Whitelisted → gắn instance vào ứng dụng tương ứng.
- `MonitorWindows` + `SystemEvent_WindowChanged` (hook sự kiện đổi cửa sổ foreground): mọi cửa sổ hiển thị, không minimize, mà không thuộc SEB hoặc whitelist → `TryHide` (`HideWindow`) → nếu không ẩn được thì `Close` (gửi lệnh đóng).

### Diệt tiến trình (`TryTerminate` + `WindowsApi/Processes/Process.cs`)
1. Tối đa 5 lần `TryClose(500ms)` → `Process.CloseMainWindow()` (đóng nhẹ, app có thể lưu).
2. Nếu còn sống: tối đa 5 lần `TryKill(500ms)` → `Process.Kill()` (TerminateProcess).
3. `WaitForTermination` chờ sự kiện `Exited`.
4. Thất bại → `MonitoringResponsibility.ApplicationMonitor_TerminationFailed` hiện Lock Screen liệt kê ứng dụng, yêu cầu người dùng tự đóng hoặc nhập quit password.

---

## 5. Hook bàn phím/chuột (`WindowsApi/Hooks`, `Monitoring/Keyboard`, `Monitoring/Mouse`)

- `KeyboardHook`/`MouseHook` gọi `SetWindowsHookEx(WH_KEYBOARD_LL / WH_MOUSE_LL)` trên một thread riêng có message loop. Mỗi sự kiện gọi callback; nếu callback trả `true` thì hook **không gọi `CallNextHookEx`** → phím/click bị nuốt, ứng dụng khác không nhận được.
- `KeyboardInterceptor.KeyboardHookCallback` chặn theo cấu hình: `Apps`, `Esc`, `F1–F12`, `LWin/RWin`, `PrintScreen`, `Alt+Esc/F4/Space/Tab`, `Ctrl+C/V/X/Esc`.
- **`KeyModifier.Injected`**: dựa trên cờ `LLKHF_INJECTED` trong `KBDLLHOOKSTRUCT` – phím do phần mềm gửi (`SendInput`, AutoHotkey, remote tool) bị chặn khi `AllowInjected = false`.
- Chỉ log khi chặn (tên phím + modifier) – **không ghi lại nội dung gõ**.
- `MouseInterceptor.MouseHookCallback`: luôn chặn nút phụ (X1/X2); chặn chuột giữa/phải theo cấu hình.

---

## 6. Clipboard (`Monitoring/Clipboard.cs`)
- `Initialize`: gọi `EmptyClipboard` ngay; nếu policy ≠ `Allow` thì chạy timer (mặc định 50 ms) liên tục xóa clipboard hệ thống.
- Browser có clipboard nội bộ riêng (policy `Isolated`) nên copy/paste trong SEB vẫn dùng được, còn dữ liệu từ ngoài không vào được.
- `Terminate`: dừng timer và xóa clipboard lần cuối.

---

## 7. Chống chụp màn hình (`UserInterface.Shared/WindowGuard.cs`)
- `Register` nhận mọi cửa sổ WPF của SEB; `Activate` → `Guard(window)` → `window.ExcludeFromCapture()` = `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`.
- Hiệu quả: các API chụp (`BitBlt`, Desktop Duplication, Graphics Capture, OBS, Teams/Zoom share…) nhận vùng đen/trong suốt; trên màn hình thật vẫn hiển thị bình thường.

---

## 8. Kiosk mode & giám sát desktop

### `Runtime/Operations/Session/KioskModeOperation.cs`
- **CreateNewDesktop**: `CreateDesktop` tạo desktop Win32 mới, `SwitchDesktop` chuyển sang; Client chạy trên desktop này. Cửa sổ của desktop gốc không hiển thị và không nhận input được.
- **DisableExplorerShell**: `TerminateExplorerShell` kill explorer.exe (mất taskbar/Start/Win+…), `RestartExplorerShell` khi kết thúc.

### `WindowsApi/Desktops/DesktopMonitor.cs`
- Timer gọi `OpenInputDesktop` + `GetUserObjectInformation(UOI_NAME)` để lấy tên desktop đang nhận input.
- Khác tên desktop SEB → log *"Detected desktop switch"* và `desktop.Activate()` (`SwitchDesktop`) chuyển lại ngay.

---

## 9. Phát hiện máy ảo (`Monitoring/VirtualMachineDetector.cs`)

`IsVirtualMachine()` = **OR** của các kiểm tra sau (chỉ cần một cái đúng):

| Hàm | Cách kiểm tra |
|---|---|
| `HasNoSystemHardware` | WMI truy vấn `CIM_Memory`, `CIM_Sensor`, `CIM_TemperatureSensor`, `Win32_Fan`, `Win32_CacheMemory`, `Win32_VoltageProbe`… Máy thật luôn có ít nhất một loại; **không có cái nào** → VM. |
| `HasVirtualDevice` | Duyệt PnP Device ID, tìm `PROD_VIRTUAL`, `HYPER_V`, `qemu`, `ven_1af4` (VirtIO), `VEN_VBOX`, `vid_80ee`, `VEN_VMWARE`… (trừ ổ đĩa ảo hợp lệ `PROD_VIRTUAL_DISK/DVD`). |
| `HasVirtualMacAddress` | MAC bắt đầu bằng `525400` (QEMU), `080027` (VirtualBox) hoặc `000000000000` (bị chỉnh). |
| `IsVirtualCpu` | Tên CPU chứa `" kvm "`. |
| `IsVirtualSystem` | BIOS chứa `hyper-v`, `virtualbox`, `vmware`, `ovmf`, `edk ii unknown`; hãng `Microsoft Corporation` (trừ Surface), `Parallels`, `QEMU`, `VMware`; model `virtualbox`. |
| `IsVirtualRegistry` → `HasLocalVirtualMachineDeviceCache` | Đọc `HKCU\...\TaskFlow\DeviceCache`, tìm mục trùng tên máy (`COMPUTERNAME`), kiểm tra `DeviceMake`/`DeviceModel` với `IsVirtualSystem`. Phát hiện cả khi WMI bị giả. |
| `integrityModule.IsVirtualMachine` | Kiểm tra native (thường dựa vào CPUID hypervisor bit, timing…). |

`VirtualMachineOperation` gọi hàm này khi bắt đầu phiên; nếu `VirtualMachinePolicy = Deny` → hủy phiên, báo lỗi.

---

## 10. Màn hình (`Monitoring/Display/DisplayMonitor.cs`)
- `TryLoadDisplays`: WMI `WmiMonitorConnectionParams` lấy `VideoOutputTechnology` của từng màn hình → `IsInternal` nếu là kết nối nội bộ (LVDS, eDP, internal), ngoài (HDMI, DP, VGA, DVI…) là external.
- `ValidateConfiguration`: hợp lệ khi `số màn hình active ≤ AllowedDisplays` **và** (nếu `InternalDisplayOnly`) tất cả đều internal. Không đọc được → tùy `IgnoreError`.
- `SystemEvents.DisplaySettingsChanged` → `MonitoringResponsibility.DisplayMonitor_DisplaySettingsChanged` kiểm tra lại; vi phạm → Lock Screen.
- `InitializeWorkingArea` cố định vùng làm việc (trừ taskbar SEB), `InitializeWallpaper` xóa hình nền.

---

## 11. System Sentinel (`Monitoring/System/*`)

Cơ chế chung: `Registry.StartMonitoring(key, name)` đăng ký giá trị cần theo dõi; một **timer 1 giây** so giá trị hiện tại với giá trị cũ, khác thì phát `ValueChanged`.

| Thành phần | Cách hoạt động |
|---|---|
| **Cursors** (`Cursors.cs`) | `Verify`: đọc mọi giá trị trong `HKCU\Control Panel\Cursors`; đường dẫn con trỏ phải nằm trong `%SystemRoot%\Cursors\` hoặc `%LocalAppData%\Microsoft\Windows\Cursors\`. File con trỏ ở chỗ khác (có thể giấu ghi chú trong hình con trỏ) → *compromised*. Theo dõi thay đổi liên tục → `CursorChanged`. |
| **EaseOfAccess** (`EaseOfAccess.cs`) | Kiểm `HKLM\...\Image File Execution Options\Utilman.exe` → `Debugger`. Giá trị phải rỗng/không tồn tại. Nếu có, bấm nút Ease of Access (hoặc Win+U) sẽ chạy chương trình khác (ví dụ cmd) **ngay cả trên desktop bảo mật** → bị đánh dấu compromised. |
| **StickyKeys** (`StickyKeys.cs`) | `SystemParametersInfo(SPI_GETSTICKYKEYS/SETSTICKYKEYS)`: lưu trạng thái cũ, tắt Sticky Keys (tránh hộp thoại/phím tắt mở cửa sổ khác), theo dõi và `Revert` khi kết thúc. |
| **SystemEvents** | `SystemEvents.SessionSwitch` → `Sentinel_SessionChanged`: phát hiện lock/unlock, chuyển user, console connect/disconnect, remote connect → Lock Screen hoặc thoát tùy cấu hình. |

`SessionIntegrityOperation` (Runtime) chạy `VerifyCursors`, `VerifyEaseOfAccess` **trước** khi bắt đầu phiên; nếu cấu hình yêu cầu mà không đạt → hủy phiên.

---

## 12. Lockdown qua Windows Service (`SafeExamBrowser.Lockdown`, `SafeExamBrowser.Service`)

Service chạy quyền **SYSTEM** nên sửa được HKLM và registry của user đang thi.

- Mỗi `FeatureConfiguration` có `DisableFeature`, `EnableFeature`, `GetStatus`, `Restore`:
  - `RegistryConfiguration`: ghi các giá trị policy, ví dụ `DisableTaskMgr`, `DisableLockWorkstation`, `NoLogoff`, `DisableChangePassword`, `HideFastUserSwitching`, `NoClose` (power)…
  - `ServiceConfiguration` (`WindowsUpdateConfiguration`): dừng/vô hiệu dịch vụ Windows Update.
- `FeatureConfigurationBackup`: lưu trạng thái gốc ra file trước khi sửa.
- **`FeatureConfigurationMonitor.Monitor/Enforce`**: lặp lại theo `timeout_ms`; với mỗi cấu hình, `GetStatus()` khác trạng thái mong muốn → log cảnh báo và `DisableFeature()`/`EnableFeature()` lại ngay. Người thi tự bật lại Task Manager bằng regedit sẽ bị đè trong vài giây.
- **`AutoRestoreMechanism`**: chạy nền khi không có phiên; nếu còn backup (do crash) thì `TryRestoreAll` khôi phục, lặp lại cho tới khi thành công (đợi user đăng nhập).
- `SessionInitializationOperation` / `LockdownOperation` / `RestoreOperation`: áp dụng khi bắt đầu, khôi phục khi kết thúc.

---

## 13. Bảo mật giao tiếp IPC giữa Runtime ↔ Client ↔ Service (`SafeExamBrowser.Communication`)

- Dùng WCF named pipe. Hai lớp token:
  1. **AuthenticationToken (startup token)**: Runtime sinh `Guid` ngẫu nhiên, truyền cho Client qua tham số dòng lệnh khi khởi chạy. `RuntimeHost/ClientHost.OnConnect(token)` chỉ chấp nhận kết nối nếu token khớp → process lạ không kết nối được.
  2. **CommunicationToken**: sau khi kết nối thành công, `BaseHost.Connect` cấp một `Guid` mới cho phiên; mọi `Send`/`Disconnect` phải mang token này (`IsAuthorized`).
- `ClientTerminationOperation`, `ClientHostDisconnectionOperation`, sự kiện `ClientTerminated` ở Runtime: Client bị kill hoặc mất kết nối → Runtime báo lỗi, dọn phiên.

---

## 14. Bộ lọc URL (`Browser/Filters`)
- `RequestFilter.Process(request)`: duyệt các rule **Block trước**, rồi Allow; không khớp → `Default` (mặc định **Block**).
- `RegexRule`: `Regex.IsMatch(url, expr, IgnoreCase)`.
- `SimplifiedRule`: tách pattern kiểu `*.example.com/path` thành regex cho từng phần scheme/userinfo/host/port/path/query/fragment rồi so khớp riêng.
- `ResourceHandler.Block` chặn request (main frame + content) bị filter từ chối, hiển thị trang thông báo.

---

## 15. Tổng hợp luồng phản ứng

```
Phát hiện vi phạm
  ├─ Trước phiên (Runtime Operations): VM, Remote, Display, Cursors, EaseOfAccess,
  │      Version, Session integrity  ──►  hủy phiên / báo lỗi
  └─ Trong phiên (Client/Runtime Responsibilities)
         ├─ Process cấm         ──► Close → Kill → Lock Screen nếu thất bại
         ├─ Cửa sổ lạ           ──► Hide → Close
         ├─ Desktop bị đổi      ──► SwitchDesktop lại
         ├─ Registry bị sửa     ──► Enforce lại (Service) / Lock Screen (Sentinel)
         ├─ Màn hình thêm       ──► Lock Screen
         ├─ App integrity sai   ──► Lock Screen (không mở được)
         └─ Runtime behavior    ──► Lock Screen + Shutdown
Lock Screen mở khóa bằng quit password (so SHA‑256) hoặc từ SEB Server.
```
