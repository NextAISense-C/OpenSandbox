use anyhow::{Context, Result};
use guissh_proto::{DisplayInfo, InputEvent, MouseButton};
use tracing::{info, warn};
use windows::core::Interface;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ,
    D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, SetTokenInformation, TokenPrimary, TokenSessionId,
    TOKEN_ALL_ACCESS,
};
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
    TerminateProcess, WaitForSingleObject, CREATE_NO_WINDOW, PROCESS_INFORMATION, STARTUPINFOW,
};
use windows::core::{PWSTR};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, MAPVK_VK_TO_VSC, MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
};

/// Returns the Windows Session ID of the current process (0 = Session 0 service).
pub fn current_session_id() -> u32 {
    unsafe {
        let mut sid = 0u32;
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut sid);
        sid
    }
}

/// Supervises a `SYSTEM` worker process inside the active physical console session (Winlogon / User A / User B).
/// Whenever the active console session changes, restarts the worker in the new session.
pub fn run_session0_supervisor(extra_args: &str) -> Result<()> {
    let exe = std::env::current_exe().context("get current exe")?;
    let mut active_child: Option<(u32, HANDLE)> = None;

    loop {
        let target_sid = unsafe { WTSGetActiveConsoleSessionId() };
        if target_sid == 0xFFFF_FFFF {
            std::thread::sleep(std::time::Duration::from_millis(500));
            continue;
        }

        let need_spawn = match active_child {
            Some((sid, handle)) => {
                let signaled = unsafe { WaitForSingleObject(handle, 0).0 == 0 };
                if sid != target_sid || signaled {
                    if !signaled {
                        unsafe {
                            let _ = TerminateProcess(handle, 0);
                        }
                    }
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    active_child = None;
                    true
                } else {
                    false
                }
            }
            None => true,
        };

        if need_spawn {
            match spawn_in_session(&exe, target_sid, extra_args) {
                Ok(h) => {
                    info!("spawned console agent in Windows Session {}", target_sid);
                    active_child = Some((target_sid, h));
                }
                Err(e) => {
                    warn!("failed to spawn in Session {}: {e:#}", target_sid);
                }
            }
        }

        std::thread::sleep(std::time::Duration::from_millis(750));
    }
}

fn spawn_in_session(exe: &std::path::Path, session_id: u32, extra_args: &str) -> Result<HANDLE> {
    unsafe {
        let mut curr_token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut curr_token)
            .context("OpenProcessToken")?;

        let mut dup_token = HANDLE::default();
        DuplicateTokenEx(
            curr_token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut dup_token,
        )
        .context("DuplicateTokenEx")?;
        let _ = CloseHandle(curr_token);

        SetTokenInformation(
            dup_token,
            TokenSessionId,
            &session_id as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        )
        .context("SetTokenInformation(TokenSessionId)")?;

        let cmd_str = format!("\"{}\" --console-agent {}", exe.display(), extra_args);
        let mut cmd_utf16: Vec<u16> = cmd_str.encode_utf16().chain(std::iter::once(0)).collect();

        let desktop_str = "winsta0\\default\0";
        let mut desktop_utf16: Vec<u16> = desktop_str.encode_utf16().collect();

        let mut si = STARTUPINFOW::default();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = PWSTR(desktop_utf16.as_mut_ptr());

        let mut pi = PROCESS_INFORMATION::default();
        let res = CreateProcessAsUserW(
            dup_token,
            None,
            PWSTR(cmd_utf16.as_mut_ptr()),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            None,
            &si,
            &mut pi,
        );
        let _ = CloseHandle(dup_token);
        res.context("CreateProcessAsUserW")?;
        let _ = CloseHandle(pi.hThread);
        Ok(pi.hProcess)
    }
}

/// Ensures the current thread is attached to the active input desktop
/// (`Winlogon` at login/lock screen, `Default` when user is logged in, or UAC prompt).
pub fn switch_to_active_desktop() -> Result<()> {
    unsafe {
        let hdesk = OpenInputDesktop(
            Default::default(),
            false,
            DESKTOP_ACCESS_FLAGS(0x01FF), // GENERIC_ALL
        )
        .context("OpenInputDesktop failed")?;
        let res = SetThreadDesktop(hdesk);
        let _ = CloseDesktop(hdesk);
        res.context("SetThreadDesktop failed")?;
    }
    Ok(())
}

pub struct WindowsCapturer {
    dxgi: Option<DxgiState>,
    width: u32,
    height: u32,
}

struct DxgiState {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: IDXGIOutputDuplication,
    staging: Option<ID3D11Texture2D>,
}

impl WindowsCapturer {
    pub fn connect() -> Result<Self> {
        let _ = switch_to_active_desktop();

        match Self::try_init_dxgi() {
            Ok((dxgi, width, height)) => {
                info!("WindowsCapturer DXGI attached ({}x{})", width, height);
                Ok(Self {
                    dxgi: Some(dxgi),
                    width,
                    height,
                })
            }
            Err(e) => {
                // On Winlogon / Secure Desktop / UAC, DXGI DuplicateOutput can return 0x80070057;
                // fall back to GDI BitBlt so pre-login screens still stream cleanly.
                let (w, h) = unsafe {
                    (
                        GetSystemMetrics(SM_CXSCREEN).max(1) as u32,
                        GetSystemMetrics(SM_CYSCREEN).max(1) as u32,
                    )
                };
                warn!("DXGI unavailable ({e:#}); using GDI fallback ({}x{})", w, h);
                Ok(Self {
                    dxgi: None,
                    width: w,
                    height: h,
                })
            }
        }
    }

    fn try_init_dxgi() -> Result<(DxgiState, u32, u32)> {
        unsafe {
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                Some(&[D3D_FEATURE_LEVEL_11_0]),
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .context("D3D11CreateDevice")?;

            let device = device.context("missing D3D11Device")?;
            let context = context.context("missing D3D11DeviceContext")?;
            let dxgi_device: IDXGIDevice = device.cast()?;
            let adapter: IDXGIAdapter = dxgi_device.GetAdapter()?;
            let output = adapter.EnumOutputs(0)?;
            let output1: IDXGIOutput1 = output.cast()?;
            let desc = output1.GetDesc()?;
            let width = (desc.DesktopCoordinates.right - desc.DesktopCoordinates.left) as u32;
            let height = (desc.DesktopCoordinates.bottom - desc.DesktopCoordinates.top) as u32;
            let duplication = output1.DuplicateOutput(&device)?;

            Ok((
                DxgiState {
                    device,
                    context,
                    duplication,
                    staging: None,
                },
                width,
                height,
            ))
        }
    }

    pub fn displays(&self) -> Vec<DisplayInfo> {
        vec![DisplayInfo {
            id: 0,
            name: "DISPLAY1".to_string(),
            width: self.width,
            height: self.height,
            refresh_hz: 60,
            is_primary: true,
        }]
    }

    pub fn session_state(&self) -> String {
        "windows-console".to_string()
    }

    pub fn capture_bgra(&mut self) -> Result<(Vec<u8>, u32, u32)> {
        let _ = switch_to_active_desktop();

        if let Some(ref mut dxgi) = self.dxgi {
            match Self::capture_dxgi(dxgi, self.width, self.height) {
                Ok(res) => return Ok(res),
                Err(e) => {
                    warn!("DXGI capture failed ({e:#}); switching to GDI fallback");
                    self.dxgi = None;
                }
            }
        }

        // GDI BitBlt fallback (works on Winlogon / Lock screen / UAC)
        // Also periodically try re-attaching DXGI once user logs into normal desktop
        Self::capture_gdi(self.width, self.height)
    }

    fn capture_dxgi(dxgi: &mut DxgiState, width: u32, height: u32) -> Result<(Vec<u8>, u32, u32)> {
        unsafe {
            let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
            let mut resource: Option<IDXGIResource> = None;
            if let Err(e) = dxgi.duplication.AcquireNextFrame(16, &mut frame_info, &mut resource) {
                if e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                    return Ok((Vec::new(), width, height));
                }
                return Err(e).context("DXGI AcquireNextFrame");
            }

            let resource = resource.context("missing DXGI resource")?;
            let tex: ID3D11Texture2D = resource.cast()?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            tex.GetDesc(&mut desc);

            if dxgi.staging.is_none() {
                desc.Usage = D3D11_USAGE_STAGING;
                desc.BindFlags = 0;
                desc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                desc.MiscFlags = 0;
                let mut staging = None;
                dxgi.device.CreateTexture2D(&desc, None, Some(&mut staging))?;
                dxgi.staging = staging;
            }

            let staging = dxgi.staging.as_ref().unwrap();
            dxgi.context.CopyResource(staging, &tex);

            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            dxgi.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;

            let row_bytes = (width as usize) * 4;
            let mut out = vec![0u8; row_bytes * (height as usize)];
            let src_ptr = mapped.pData as *const u8;
            for y in 0..(height as usize) {
                let src_row = std::slice::from_raw_parts(
                    src_ptr.add(y * mapped.RowPitch as usize),
                    row_bytes,
                );
                out[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(src_row);
            }

            dxgi.context.Unmap(staging, 0);
            let _ = dxgi.duplication.ReleaseFrame();

            Ok((out, width, height))
        }
    }

    fn capture_gdi(width: u32, height: u32) -> Result<(Vec<u8>, u32, u32)> {
        unsafe {
            let hdc_screen = GetDC(None);
            if hdc_screen.is_invalid() {
                anyhow::bail!("GetDC(NULL) failed");
            }
            let hdc_mem = CreateCompatibleDC(hdc_screen);
            let hbm = CreateCompatibleBitmap(hdc_screen, width as i32, height as i32);
            let old = SelectObject(hdc_mem, hbm);

            let _ = BitBlt(
                hdc_mem,
                0,
                0,
                width as i32,
                height as i32,
                hdc_screen,
                0,
                0,
                SRCCOPY,
            );

            let mut bmi = BITMAPINFO::default();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            };

            let mut out = vec![0u8; (width as usize) * (height as usize) * 4];
            let rows = GetDIBits(
                hdc_mem,
                hbm,
                0,
                height,
                Some(out.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            );

            SelectObject(hdc_mem, old);
            let _ = DeleteObject(hbm);
            let _ = DeleteDC(hdc_mem);
            ReleaseDC(None, hdc_screen);

            if rows == 0 {
                anyhow::bail!("GetDIBits failed");
            }
            Ok((out, width, height))
        }
    }
}

pub struct WindowsInputInjector;

impl WindowsInputInjector {
    pub fn new(_w: i32, _h: i32) -> Self {
        Self
    }

    pub fn handle_input(&mut self, ev: &InputEvent) {
        let _ = switch_to_active_desktop();
        unsafe {
            match ev {
                InputEvent::MouseMoveAbs { x_norm, y_norm } => {
                    let _ = (
                        GetSystemMetrics(SM_CXVIRTUALSCREEN),
                        GetSystemMetrics(SM_CYVIRTUALSCREEN),
                    );
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: (x_norm.clamp(0.0, 1.0) * 65535.0) as i32,
                                dy: (y_norm.clamp(0.0, 1.0) * 65535.0) as i32,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
                }
                InputEvent::MouseMoveRel { dx, dy } => {
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: *dx,
                                dy: *dy,
                                mouseData: 0,
                                dwFlags: MOUSEEVENTF_MOVE,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
                }
                InputEvent::MouseButton { button, pressed } => {
                    let flags = match (button, pressed) {
                        (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
                        (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
                        (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                        (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
                        (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                        (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
                        _ => return,
                    };
                    let input = INPUT {
                        r#type: INPUT_MOUSE,
                        Anonymous: INPUT_0 {
                            mi: MOUSEINPUT {
                                dx: 0,
                                dy: 0,
                                mouseData: 0,
                                dwFlags: flags,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
                }
                InputEvent::MouseWheel { delta_x, delta_y } => {
                    if delta_y.abs() > 0.01 {
                        let input = INPUT {
                            r#type: INPUT_MOUSE,
                            Anonymous: INPUT_0 {
                                mi: MOUSEINPUT {
                                    dx: 0,
                                    dy: 0,
                                    mouseData: (delta_y * 120.0) as i32 as u32,
                                    dwFlags: MOUSEEVENTF_WHEEL,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        };
                        SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
                    }
                    if delta_x.abs() > 0.01 {
                        let input = INPUT {
                            r#type: INPUT_MOUSE,
                            Anonymous: INPUT_0 {
                                mi: MOUSEINPUT {
                                    dx: 0,
                                    dy: 0,
                                    mouseData: (delta_x * 120.0) as i32 as u32,
                                    dwFlags: MOUSEEVENTF_HWHEEL,
                                    time: 0,
                                    dwExtraInfo: 0,
                                },
                            },
                        };
                        SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
                    }
                }
                InputEvent::Key {
                    scancode,
                    key_name,
                    pressed,
                } => {
                    let (vk, extended) = map_key_name_to_vk(key_name);
                    let scan = if *scancode > 0 {
                        *scancode as u16
                    } else if vk != 0 {
                        MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) as u16
                    } else {
                        0
                    };
                    if vk == 0 && scan == 0 {
                        return;
                    }
                    let mut flags = Default::default();
                    if extended {
                        flags |= KEYEVENTF_EXTENDEDKEY;
                    }
                    if !pressed {
                        flags |= KEYEVENTF_KEYUP;
                    }
                    let input = INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(vk),
                                wScan: scan,
                                dwFlags: flags,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    };
                    SendInput(&[input], std::mem::size_of::<INPUT>() as i32);
                }
                InputEvent::SendCtrlAltDel => {
                    warn!("SendCtrlAltDel requested; requires Sas.dll SendSAS(FALSE) under LocalSystem service");
                }
                _ => {}
            }
        }
    }
}

/// Maps `egui::Key` debug names (e.g. "A", "Num1", "Enter", "ControlLeft") to Windows Virtual-Key codes.
fn map_key_name_to_vk(name: &str) -> (u16, bool) {
    if name.len() == 1 {
        let ch = name.chars().next().unwrap();
        if ch.is_ascii_alphabetic() {
            return (ch.to_ascii_uppercase() as u16, false);
        }
    }
    if let Some(d) = name.strip_prefix("Num") {
        if d.len() == 1 && d.chars().all(|c| c.is_ascii_digit()) {
            return (d.chars().next().unwrap() as u16, false);
        }
    }
    if let Some(fnum) = name.strip_prefix('F') {
        if let Ok(n) = fnum.parse::<u16>() {
            if (1..=24).contains(&n) {
                return (0x70 + (n - 1), false);
            }
        }
    }
    match name {
        "Backspace" => (0x08, false),
        "Tab" => (0x09, false),
        "Enter" | "Return" => (0x0D, false),
        "ShiftLeft" | "Shift" => (0xA0, false),
        "ControlLeft" | "Control" => (0xA2, false),
        "AltLeft" | "Alt" => (0xA4, false),
        "MetaLeft" | "Super" => (0x5B, true),
        "Escape" => (0x1B, false),
        "Space" => (0x20, false),
        "PageUp" => (0x21, true),
        "PageDown" => (0x22, true),
        "End" => (0x23, true),
        "Home" => (0x24, true),
        "ArrowLeft" => (0x25, true),
        "ArrowUp" => (0x26, true),
        "ArrowRight" => (0x27, true),
        "ArrowDown" => (0x28, true),
        "Insert" => (0x2D, true),
        "Delete" => (0x2E, true),
        "Semicolon" => (0xBA, false),
        "Equals" | "Plus" => (0xBB, false),
        "Comma" => (0xBC, false),
        "Minus" => (0xBD, false),
        "Period" => (0xBE, false),
        "Slash" => (0xBF, false),
        "Backtick" => (0xC0, false),
        "OpenBracket" => (0xDB, false),
        "Backslash" => (0xDC, false),
        "CloseBracket" => (0xDD, false),
        "Quote" => (0xDE, false),
        _ => (0, false),
    }
}

