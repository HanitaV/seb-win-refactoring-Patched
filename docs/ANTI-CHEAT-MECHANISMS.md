# Cơ chế bảo mật chống gian lận – Safe Exam Browser (Windows)

Tài liệu liệt kê các hàm/thành phần trong mã nguồn mà SEB dùng để chống gian lận khi thi, nhóm theo chức năng.

> Ghi chú: SEB **không có keylogger** (không ghi lại nội dung gõ phím). Nó chỉ dùng low-level keyboard/mouse hook để **chặn** phím/nút chuột bị cấm, và chỉ ghi log khi có phím bị chặn.

---

## 1. Kiểm tra toàn vẹn (Integrity)

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.Configuration/Integrity/IntegrityModule.cs` | `TryVerifyApplicationIntegrity` → native `VerifyApplicationIntegrity` | Kiểm tra file thực thi/assembly của SEB chưa bị sửa đổi |
| | `TryVerifyRuntimeIntegrity` → native `VerifyRuntimeBehavior`, `VerifyRuntimeComponents` | Phát hiện hành vi bất thường lúc chạy (debugger, DLL lạ bị nạp...) – log qua `LogRuntimeBehaviorViolation`, `LogRuntimeComponentsViolation` |
| | `TryVerifySessionIntegrity`, `CacheSession`, `ClearSession` | Phát hiện phiên thi trước bị kết thúc bất thường (crash/kill giữa chừng) |
| | `TryCalculateBrowserExamKey`, `TryCalculateAppSignatureKey` | Tính Browser Exam Key / App Signature Key (native) để server xác thực client gốc |
| | `IsVirtualMachine`, `IsRemoteSession` | Phát hiện VM / Remote Desktop (native) |
| `SafeExamBrowser.Client/Responsibilities/IntegrityResponsibility.cs` | `StartIntegrityMonitoring`, `VerifyApplicationIntegrity`, `VerifyRuntimeIntegrity`, `VerifySessionIntegrity`, `Handle*IntegrityStatus` | Kiểm tra định kỳ bằng timer trong Client; vi phạm → cảnh báo / khóa |
| `SafeExamBrowser.Runtime/Responsibilities/IntegrityResponsibility.cs` | `StartIntegrityMonitoring`, `VerifyRuntimeIntegrity`, `HandleRuntimeIntegrityStatus` | Kiểm tra định kỳ trong Runtime |
| `SafeExamBrowser.Runtime/Operations/Bootstrap/IntegrityOperation.cs` | `Perform` | Kiểm tra toàn vẹn ngay khi khởi động |
| `SafeExamBrowser.Runtime/Operations/Session/VersionRestrictionOperation.cs` | — | Bắt buộc phiên bản SEB theo cấu hình |

## 2. Xác thực với server thi (Browser Exam Key)

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.Browser/Handlers/ResourceHandler.cs` | `AppendCustomHeaders` | Gắn header `X-SafeExamBrowser-ConfigKeyHash` và `X-SafeExamBrowser-RequestHash` vào mỗi request |
| `SafeExamBrowser.Configuration/Cryptography/KeyGenerator.cs` | `CalculateConfigurationKeyHash`, `CalculateBrowserExamKeyHash` | Hash theo URL – server (Moodle/LMS) từ chối nếu không khớp |
| `SafeExamBrowser.Browser/Handlers/ResourceHandler.cs` | `Block` | Chặn URL không nằm trong bộ lọc |

## 3. Diệt tiến trình bị cấm (Kill process)

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.Monitoring/Applications/ApplicationMonitor.cs` | `Initialize`, `InitializeBlacklist`, `InitializeWhitelist` | Lúc bắt đầu: liệt kê tiến trình blacklist cần đóng |
| | `MonitorProcesses` (timer `Timer_Elapsed`) | Quét định kỳ tiến trình mới, kiểm tra `IsAllowed` |
| | `MonitorWindows`, `SystemEvent_WindowChanged`, `IsAllowed(Window)`, `TryHide`, `Close` | Ẩn/đóng cửa sổ của ứng dụng không được phép khi nó được focus |
| | `TryTerminate(IProcess, gracefully, kill)` | Đóng nhẹ (`TryClose`) rồi cưỡng bức (`TryKill`) |
| | `BelongsToApplication` | So khớp theo tên, tên gốc (OriginalFilename) **và chữ ký số** – chống đổi tên file exe |
| | `BelongsToSafeExamBrowser` | Nhận diện tiến trình SEB qua chữ ký số (thumbprint chứng chỉ) |
| | `HandleExplorerStart` | Phát hiện explorer.exe khởi động lại → báo Client |
| `SafeExamBrowser.WindowsApi/Processes/Process.cs` | `TryClose`, `TryKill`, `WaitForTermination` | Gửi close message / `Process.Kill()` |
| `SafeExamBrowser.WindowsApi/Processes/ProcessFactory.cs` | `LoadProcessNamesFor` | Lấy path, original name, signature của tiến trình |
| `SafeExamBrowser.Client/Responsibilities/MonitoringResponsibility.cs` | `ApplicationMonitor_TerminationFailed`, `ApplicationMonitor_ExplorerStarted` | Không diệt được → khóa màn hình (Lock Screen) yêu cầu mật khẩu |

## 4. Chặn bàn phím / chuột (Hook)

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.WindowsApi/Hooks/KeyboardHook.cs`, `MouseHook.cs` | `SetWindowsHookEx(WH_KEYBOARD_LL / WH_MOUSE_LL)` | Low-level hook toàn hệ thống |
| `SafeExamBrowser.Monitoring/Keyboard/KeyboardInterceptor.cs` | `KeyboardHookCallback` | Chặn: Win, Apps, Alt+Tab, Alt+Esc, Alt+Space, Alt+F4, Ctrl+Esc, F1–F12, PrintScreen, Ctrl+C/V/X, và **phím giả lập (Injected)** – chống AutoHotkey/macro |
| `SafeExamBrowser.Monitoring/Mouse/MouseInterceptor.cs` | `MouseHookCallback` | Chặn nút chuột phải/giữa/phụ |

## 5. Clipboard

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.Monitoring/Clipboard.cs` | `Initialize`, `Timer_Elapsed`, `Terminate` | Xóa clipboard khi bắt đầu/kết thúc và định kỳ (`EmptyClipboard`) theo `ClipboardPolicy` – chống copy đáp án từ ngoài vào |

## 6. Chống chụp/quay màn hình

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.UserInterface.Shared/WindowGuard.cs` | `Activate`, `Register`, `Guard` → `ExcludeFromCapture` | `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` – cửa sổ SEB hiển thị đen khi bị chụp/quay/chia sẻ |
| `SafeExamBrowser.Client/Operations/WindowGuardOperation.cs` | `Perform` | Bật WindowGuard khi khởi động Client |
| `KeyboardInterceptor` | chặn `PrintScreen` | |

## 7. Kiosk mode / Desktop riêng

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.Runtime/Operations/Session/KioskModeOperation.cs` | `CreateCustomDesktop`, `CloseCustomDesktop` | Chạy SEB trên desktop Windows riêng (`CreateDesktop`/`SwitchDesktop`) – ứng dụng khác không hiện |
| | `TerminateExplorerShell`, `RestartExplorerShell` | Tắt explorer (taskbar, Start) ở chế độ Disable Explorer Shell |
| `SafeExamBrowser.WindowsApi/Desktops/DesktopMonitor.cs` | `Start`, `Timer_Elapsed` | Phát hiện bị chuyển khỏi desktop SEB → tự chuyển lại |

## 8. Phát hiện máy ảo / Remote / màn hình phụ

| Thành phần | Hàm | Mục đích |
|---|---|---|
| `SafeExamBrowser.Monitoring/VirtualMachineDetector.cs` | `IsVirtualMachine`, `IsVirtualSystem`, `IsVirtualCpu`, `HasVirtualMacAddress`, `HasVirtualDevice`, `IsVirtualRegistry`, `HasNoSystemHardware`, `HasLocalVirtualMachineDeviceCache` | Kiểm tra BIOS, hãng/model, CPU, MAC (VMware/VirtualBox/Hyper-V...), PnP device, registry |
| `SafeExamBrowser.Runtime/Operations/Session/VirtualMachineOperation.cs` | `Perform` | Từ chối chạy trong VM nếu cấu hình cấm |
| `SafeExamBrowser.Monitoring/RemoteSessionDetector.cs` + `RemoteSessionOperation.cs` | `IsRemoteSession` | Từ chối chạy qua Remote Desktop |
| `SafeExamBrowser.Monitoring/Display/DisplayMonitor.cs` | `ValidateConfiguration`, `TryLoadDisplays`, `StartMonitoringDisplayChanges`, `SystemEvents_DisplaySettingsChanged` | Giới hạn số màn hình, cấm màn hình gắn ngoài theo `VideoOutputTechnology` (HDMI/DP...) |
| `MonitoringResponsibility.DisplayMonitor_DisplaySettingsChanged` | | Cắm thêm màn hình giữa giờ → khóa |

## 9. System Sentinel (cài đặt hệ thống)

| `SafeExamBrowser.Monitoring/System/SystemSentinel.cs` | Hàm | Mục đích |
|---|---|---|
| | `DisableStickyKeys`, `RevertStickyKeys`, `StartMonitoringStickyKeys` | Sticky Keys |
| | `VerifyCursors`, `StartMonitoringCursors` | Phát hiện con trỏ chuột bị thay bằng file tùy chỉnh (giấu thông tin) |
| | `VerifyEaseOfAccess`, `StartMonitoringEaseOfAccess` | Phát hiện thay `utilman.exe`/Ease of Access debugger (lỗ hổng mở app tại màn hình khóa) |
| | `StartMonitoringSystemEvents` | Phát hiện chuyển user / lock / session switch |
| `SafeExamBrowser.Runtime/Operations/Session/SessionIntegrityOperation.cs` | `VerifyCursors`, `VerifyEaseOfAccess`, `InitializeStickyKeys` | Kiểm tra trước khi bắt đầu phiên |
| `MonitoringResponsibility` | `Sentinel_CursorChanged`, `Sentinel_EaseOfAccessChanged`, `Sentinel_SessionChanged`, `Sentinel_StickyKeysChanged` | Phản ứng (khóa màn hình) khi thay đổi |

## 10. Lockdown hệ thống (Service – chạy quyền SYSTEM)

| Thành phần | Mục đích |
|---|---|
| `SafeExamBrowser.Service/Operations/LockdownOperation.cs` | Áp dụng các cấu hình dưới khi bắt đầu phiên |
| `Lockdown/FeatureConfigurations/RegistryConfigurations/UserHive/*` | Tắt Task Manager, Lock Workstation, Sign out, Change Password, Power options, Find Printer, Chrome notifications, VMware overlay |
| `.../MachineHive/*` | Tắt Switch User, Ease of Access, Network options, Remote connection, Power options |
| `.../ServiceConfigurations/WindowsUpdateConfiguration.cs` | Tắt Windows Update |
| `Lockdown/FeatureConfigurationMonitor.cs` – `Observe`, `Monitor`, `Enforce` | Giám sát định kỳ; nếu bị sửa lại thì **áp dụng lại** |
| `Lockdown/FeatureConfigurationBackup.cs`, `AutoRestoreMechanism.cs` – `AutoRestore`, `TryRestoreAll` | Sao lưu & khôi phục cấu hình gốc (kể cả sau crash) |
| `SafeExamBrowser.Runtime/Operations/Session/ServiceOperation.cs` | Bắt buộc service phải chạy (tùy cấu hình) |

## 11. Khác

- `SafeExamBrowser.Runtime/Operations/Session/ClientTerminationOperation.cs`, `ClientHostDisconnectionOperation.cs`: phát hiện Client bị kill/mất kết nối IPC với Runtime.
- `SafeExamBrowser.Proctoring`: giám sát qua camera/màn hình (screen proctoring) gửi lên server.
- `SafeExamBrowser.Server`: SEB Server – gửi log, ping, trạng thái, cho phép khóa/kết thúc từ xa.
- Lock Screen + mật khẩu thoát (Quit password) dùng chung cho mọi vi phạm.
