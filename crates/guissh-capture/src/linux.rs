use anyhow::{Context, Result};
use guissh_proto::{DisplayInfo, InputEvent, MouseButton};
use std::fs::{self, File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use tracing::{debug, info, warn};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{ConnectionExt, ImageFormat};
use x11rb::rust_connection::RustConnection;

/// Discovers active X11 display and XAUTHORITY across login managers (GDM/LightDM/SDDM) and user sessions.
pub fn discover_x11_session() -> Option<(String, Option<String>)> {
    // 1. If already set in environment, try it first
    if let Ok(disp) = std::env::var("DISPLAY") {
        let auth = std::env::var("XAUTHORITY").ok();
        return Some((disp, auth));
    }

    // 2. Find active X11 socket in /tmp/.X11-unix
    let mut displays = Vec::new();
    if let Ok(entries) = fs::read_dir("/tmp/.X11-unix") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(num) = name.strip_prefix('X') {
                displays.push(format!(":{num}"));
            }
        }
    }
    displays.sort();
    let display = displays.into_iter().next()?;

    // 3. Locate matching Xauthority (supports GDM, SDDM, LightDM, and logged-in users)
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(run_user) = fs::read_dir("/run/user") {
        for entry in run_user.flatten() {
            let p = entry.path();
            candidates.push(p.join("gdm/Xauthority"));
            if let Ok(files) = fs::read_dir(&p) {
                for f in files.flatten() {
                    let fname = f.file_name().to_string_lossy().to_string();
                    if fname.starts_with(".mutter-Xwaylandauth") || fname.starts_with("xauth") {
                        candidates.push(f.path());
                    }
                }
            }
        }
    }
    for dir in ["/var/run/sddm", "/run/lightdm/root", "/var/run/lightdm/root"] {
        if let Ok(files) = fs::read_dir(dir) {
            for f in files.flatten() {
                candidates.push(f.path());
            }
        }
    }
    if let Ok(homes) = fs::read_dir("/home") {
        for h in homes.flatten() {
            candidates.push(h.path().join(".Xauthority"));
        }
    }
    candidates.push(PathBuf::from("/root/.Xauthority"));

    for c in candidates {
        if c.exists() {
            if let Some(s) = c.to_str() {
                std::env::set_var("DISPLAY", &display);
                std::env::set_var("XAUTHORITY", s);
                return Some((display, Some(s.to_string())));
            }
        }
    }

    std::env::set_var("DISPLAY", &display);
    Some((display, None))
}

pub struct LinuxCapturer {
    conn: RustConnection,
    root: u32,
    width: u16,
    height: u16,
    display_name: String,
}

impl LinuxCapturer {
    pub fn connect() -> Result<Self> {
        let (disp, auth) = discover_x11_session()
            .context("no active X11 display found (check Xorg/Xwayland)")?;
        debug!("connecting to X11 display={} auth={:?}", disp, auth);
        let (conn, screen_num) = RustConnection::connect(Some(&disp))
            .with_context(|| format!("connect X11 {disp}"))?;
        let screen = &conn.setup().roots[screen_num];
        let root = screen.root;
        let width = screen.width_in_pixels;
        let height = screen.height_in_pixels;
        info!("LinuxCapturer attached to {} ({}x{})", disp, width, height);
        Ok(Self {
            conn,
            root,
            width,
            height,
            display_name: disp,
        })
    }

    pub fn displays(&self) -> Vec<DisplayInfo> {
        vec![DisplayInfo {
            id: 0,
            name: self.display_name.clone(),
            width: self.width as u32,
            height: self.height as u32,
            refresh_hz: 60,
            is_primary: true,
        }]
    }

    pub fn session_state(&self) -> String {
        if PathBuf::from("/run/user").exists() {
            "linux-console".to_string()
        } else {
            "linux-prelogin".to_string()
        }
    }

    /// Captures the full root window as BGRA8 pixels.
    pub fn capture_bgra(&self) -> Result<(Vec<u8>, u32, u32)> {
        let reply = self
            .conn
            .get_image(
                ImageFormat::Z_PIXMAP,
                self.root,
                0,
                0,
                self.width,
                self.height,
                !0,
            )?
            .reply()
            .context("X11 get_image reply")?;
        Ok((reply.data, self.width as u32, self.height as u32))
    }
}

/// Kernel-level `/dev/uinput` virtual keyboard + absolute/relative mouse.
/// Works at login screen (GDM/SDDM/LightDM), TTY, X11, and Wayland.
pub struct LinuxInputInjector {
    uinput: Option<File>,
    screen_w: i32,
    screen_h: i32,
}

impl LinuxInputInjector {
    pub fn new(screen_w: i32, screen_h: i32) -> Self {
        match Self::open_uinput() {
            Ok(f) => {
                info!("initialized /dev/uinput virtual input device");
                Self {
                    uinput: Some(f),
                    screen_w,
                    screen_h,
                }
            }
            Err(e) => {
                warn!("/dev/uinput unavailable ({e}); input injection will be disabled unless running as root or in input group");
                Self {
                    uinput: None,
                    screen_w,
                    screen_h,
                }
            }
        }
    }

    fn open_uinput() -> Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .open("/dev/uinput")
            .context("open /dev/uinput")?;
        let fd = file.as_raw_fd();

        unsafe {
            // Linux <linux/input.h> & <linux/uinput.h> constants
            const EV_SYN: u16 = 0x00;
            const EV_KEY: u16 = 0x01;
            const EV_REL: u16 = 0x02;
            const EV_ABS: u16 = 0x03;

            const UI_SET_EVBIT: libc::c_ulong = 0x40045564;
            const UI_SET_KEYBIT: libc::c_ulong = 0x40045565;
            const UI_SET_RELBIT: libc::c_ulong = 0x40045566;
            const UI_SET_ABSBIT: libc::c_ulong = 0x40045567;
            const UI_DEV_SETUP: libc::c_ulong = 0x405c5503;
            const UI_ABS_SETUP: libc::c_ulong = 0x401c5504;
            const UI_DEV_CREATE: libc::c_ulong = 0x5501;

            libc::ioctl(fd, UI_SET_EVBIT, EV_SYN as libc::c_int);
            libc::ioctl(fd, UI_SET_EVBIT, EV_KEY as libc::c_int);
            libc::ioctl(fd, UI_SET_EVBIT, EV_REL as libc::c_int);
            libc::ioctl(fd, UI_SET_EVBIT, EV_ABS as libc::c_int);

            // Mouse buttons
            for btn in [0x110, 0x111, 0x112, 0x113, 0x114] {
                libc::ioctl(fd, UI_SET_KEYBIT, btn);
            }
            // Keyboard keys 1..248
            for code in 1..248 {
                libc::ioctl(fd, UI_SET_KEYBIT, code);
            }

            // Relative axes (for 3D CAD orbit + scroll)
            for rel in [0, 1, 6, 8] {
                libc::ioctl(fd, UI_SET_RELBIT, rel);
            }

            // Absolute axes (0..65535)
            libc::ioctl(fd, UI_SET_ABSBIT, 0); // ABS_X
            libc::ioctl(fd, UI_SET_ABSBIT, 1); // ABS_Y

            #[repr(C)]
            struct InputAbsInfo {
                value: i32,
                minimum: i32,
                maximum: i32,
                fuzz: i32,
                flat: i32,
                resolution: i32,
            }
            #[repr(C)]
            struct UinputAbsSetup {
                code: u16,
                absinfo: InputAbsInfo,
            }
            for code in [0u16, 1u16] {
                let abs = UinputAbsSetup {
                    code,
                    absinfo: InputAbsInfo {
                        value: 0,
                        minimum: 0,
                        maximum: 65535,
                        fuzz: 0,
                        flat: 0,
                        resolution: 0,
                    },
                };
                libc::ioctl(fd, UI_ABS_SETUP, &abs);
            }

            #[repr(C)]
            struct InputId {
                bustype: u16,
                vendor: u16,
                product: u16,
                version: u16,
            }
            #[repr(C)]
            struct UinputSetup {
                id: InputId,
                name: [u8; 80],
                ff_effects_max: u32,
            }
            let mut setup = UinputSetup {
                id: InputId {
                    bustype: 0x06, // BUS_VIRTUAL
                    vendor: 0x1234,
                    product: 0x5678,
                    version: 1,
                },
                name: [0u8; 80],
                ff_effects_max: 0,
            };
            let label = b"guissh-virtual-input";
            setup.name[..label.len()].copy_from_slice(label);

            if libc::ioctl(fd, UI_DEV_SETUP, &setup) < 0 {
                anyhow::bail!("UI_DEV_SETUP failed");
            }
            if libc::ioctl(fd, UI_DEV_CREATE) < 0 {
                anyhow::bail!("UI_DEV_CREATE failed");
            }
        }
        Ok(file)
    }

    fn emit(&mut self, type_: u16, code: u16, value: i32) {
        let Some(ref mut f) = self.uinput else {
            return;
        };
        use std::io::Write;
        #[repr(C)]
        struct InputEventRaw {
            tv_sec: libc::time_t,
            tv_usec: libc::suseconds_t,
            type_: u16,
            code: u16,
            value: i32,
        }
        let ev = InputEventRaw {
            tv_sec: 0,
            tv_usec: 0,
            type_,
            code,
            value,
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&ev as *const InputEventRaw) as *const u8,
                std::mem::size_of::<InputEventRaw>(),
            )
        };
        let _ = f.write_all(bytes);
    }

    fn sync(&mut self) {
        self.emit(0x00, 0, 0);
    }

    pub fn handle_input(&mut self, ev: &InputEvent) {
        const EV_KEY: u16 = 0x01;
        const EV_REL: u16 = 0x02;
        const EV_ABS: u16 = 0x03;
        let _ = (self.screen_w, self.screen_h);
        match ev {
            InputEvent::MouseMoveAbs { x_norm, y_norm } => {
                let x = (x_norm.clamp(0.0, 1.0) * 65535.0) as i32;
                let y = (y_norm.clamp(0.0, 1.0) * 65535.0) as i32;
                self.emit(EV_ABS, 0, x);
                self.emit(EV_ABS, 1, y);
                self.sync();
            }
            InputEvent::MouseMoveRel { dx, dy } => {
                self.emit(EV_REL, 0, *dx);
                self.emit(EV_REL, 1, *dy);
                self.sync();
            }
            InputEvent::MouseButton { button, pressed } => {
                let code = match button {
                    MouseButton::Left => 0x110,
                    MouseButton::Right => 0x111,
                    MouseButton::Middle => 0x112,
                    MouseButton::Back => 0x113,
                    MouseButton::Forward => 0x114,
                };
                self.emit(EV_KEY, code, if *pressed { 1 } else { 0 });
                self.sync();
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                if delta_y.abs() > 0.01 {
                    self.emit(EV_REL, 8, delta_y.signum() as i32);
                }
                if delta_x.abs() > 0.01 {
                    self.emit(EV_REL, 6, delta_x.signum() as i32);
                }
                self.sync();
            }
            InputEvent::Key {
                scancode,
                key_name,
                pressed,
            } => {
                let code = map_key_to_linux_keycode(*scancode, key_name);
                if code > 0 {
                    self.emit(EV_KEY, code, if *pressed { 1 } else { 0 });
                    self.sync();
                }
            }
            InputEvent::SendCtrlAltDel => {
                for k in [29u16, 56, 111] {
                    self.emit(EV_KEY, k, 1);
                }
                self.sync();
                for k in [111u16, 56, 29] {
                    self.emit(EV_KEY, k, 0);
                }
                self.sync();
            }
            _ => {}
        }
    }
}

fn map_key_to_linux_keycode(scancode: u32, name: &str) -> u16 {
    if scancode > 0 && scancode < 248 {
        return scancode as u16;
    }
    match name {
        "Escape" => 1,
        "Num1" => 2, "Num2" => 3, "Num3" => 4, "Num4" => 5, "Num5" => 6,
        "Num6" => 7, "Num7" => 8, "Num8" => 9, "Num9" => 10, "Num0" => 11,
        "Minus" => 12, "Equals" | "Plus" => 13, "Backspace" => 14, "Tab" => 15,
        "Q" => 16, "W" => 17, "E" => 18, "R" => 19, "T" => 20,
        "Y" => 21, "U" => 22, "I" => 23, "O" => 24, "P" => 25,
        "OpenBracket" => 26, "CloseBracket" => 27, "Enter" | "Return" => 28,
        "ControlLeft" | "Control" => 29,
        "A" => 30, "S" => 31, "D" => 32, "F" => 33, "G" => 34,
        "H" => 35, "J" => 36, "K" => 37, "L" => 38,
        "Semicolon" => 39, "Quote" => 40, "Backtick" => 41,
        "ShiftLeft" | "Shift" => 42, "Backslash" => 43,
        "Z" => 44, "X" => 45, "C" => 46, "V" => 47, "B" => 48,
        "N" => 49, "M" => 50, "Comma" => 51, "Period" => 52, "Slash" => 53,
        "AltLeft" | "Alt" => 56, "Space" => 57,
        "F1" => 59, "F2" => 60, "F3" => 61, "F4" => 62, "F5" => 63,
        "F6" => 64, "F7" => 65, "F8" => 66, "F9" => 67, "F10" => 68,
        "F11" => 87, "F12" => 88,
        "Home" => 102, "ArrowUp" => 103, "PageUp" => 104,
        "ArrowLeft" => 105, "ArrowRight" => 106, "End" => 107,
        "ArrowDown" => 108, "PageDown" => 109, "Insert" => 110, "Delete" => 111,
        "MetaLeft" | "Super" => 125,
        _ => 0,
    }
}

