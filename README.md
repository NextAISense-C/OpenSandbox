# GUI-SSH (`guissh`)

Cross-platform, pre-login, low-latency **GUI Remote Desktop over QUIC + SSH Ed25519 Authentication** — built for **Windows & Linux** multi-user systems and heavy 3D CAD workloads like **SolidWorks**.

---

## Key Features

- **Pre-Login & Multi-User Console Access:**
  - **Windows:** Runs as a boot-time `SYSTEM` task (`schtasks /SC ONSTART`) with a **Session 0 → Active Console Session supervisor** (`WTSGetActiveConsoleSessionId`), **DXGI Desktop Duplication** for 60 FPS desktop/SolidWorks capture, and automatic **GDI `BitBlt` fallback** for the Windows Login Screen (`Winlogon`), Lock Screen, and UAC prompts.
  - **Linux:** Runs as a `systemd` root service with automatic `DISPLAY` / `XAUTHORITY` discovery across GDM/SDDM/LightDM login screens and kernel-level `/dev/uinput` keyboard/mouse injection.
- **60 FPS Zero-Delay Video Pipeline:**
  - **H.264 Annex-B (`ffmpeg` pipe):** Automatically probes working hardware encoders (`h264_nvenc` → `h264_qsv` → `h264_amf` → `h264_vaapi` → `libx264`) with zero B-frames (`-bf 0`), `-flush_packets 1`, and 6–8 Mbps WAN-friendly bitrate.
  - **Lossless 4:4:4 `DirtyTilesZstd` fallback:** Crisp, zero-dependency 64×64 Zstd-compressed dirty tiles when `ffmpeg` is not present.
- **SSH-Grade Security + Simple Access PIN:**
  - Encrypted QUIC (TLS 1.3) transport tuned for **Tailscale / VPNs** (`1200`-byte MTU).
  - Ed25519 challenge-response authentication compatible with `ssh-ed25519` keys, plus an optional persistent 6-digit **Access PIN** in the all-in-one GUI.
- **CAD & Remote Controls:**
  - **Fullscreen Mode (`F11` / `Ctrl+Q` to exit)** with cursor confinement (keeps `Esc` free for SolidWorks).
  - **CAD Relative Orbit** mode, **`⊞ Win`** Start-menu button, **`Ctrl+Alt+Del`**, and live **Signal Strength (RTT ms)** + **FPS** readout.

---

## Repository Structure

| Crate | Purpose |
| :--- | :--- |
| `crates/guissh-proto` | Wire framing, Ed25519 `ssh-ed25519` keys, input/video/relay protocol messages |
| `crates/guissh-transport` | `quinn` QUIC endpoints (1200-byte MTU, 16–32 MiB windows) & Ed25519 auth |
| `crates/guissh-capture` | Windows DXGI + GDI + `SendInput`, Linux X11 + `/dev/uinput`, DirtyTile & H.264 codecs |
| `crates/guissh-host` (`guisshd`) | Headless boot-time host daemon & `--install` / `--uninstall` service setup |
| `crates/guissh-client` (`guissh`) | All-in-one GUI Viewer + embedded Host launcher (`eframe`/`egui`) |
| `crates/guissh-relay` (`guissh-relay`) | Optional standalone Rendezvous / NAT-traversal server |

---

## Prerequisites & Building

### Linux (Ubuntu / Debian)
1. **Install system build tools, Rust, and optional `ffmpeg` (for 60 FPS H.264):**
   ```bash
   sudo apt update && sudo apt install -y git curl build-essential pkg-config ffmpeg
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
   source "$HOME/.cargo/env"
   ```
2. **Clone & build:**
   ```bash
   git clone https://github.com/NextAISense-C/OpenSandbox.git
   cd OpenSandbox
   cargo build --release --workspace
   ```

### Windows
1. **Install Rust, Visual Studio C++ Build Tools, and optional `ffmpeg` (for 60 FPS H.264 / Intel QSV / NVENC):**
   ```powershell
   winget install Rustlang.Rustup
   winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   winget install Gyan.FFmpeg
   ```
   *(Restart PowerShell after installing so `cargo`, `cl.exe`, and `ffmpeg.exe` are on `PATH`.)*
2. **Clone & build:**
   ```powershell
   git clone https://github.com/NextAISense-C/OpenSandbox.git
   cd OpenSandbox
   cargo build --release --workspace
   ```

Release binaries are written to `target/release/` (`guissh`, `guisshd`, `guissh-relay`, with `.exe` on Windows).

---

## Recommended Setup: Windows Host ↔ Linux Viewer (via Tailscale)

This gives **unattended pre-login access from anywhere** (see the Windows login screen, switch between multiple users, and use SolidWorks with no changing PINs):

1. **Install Tailscale** on both Windows and Linux and sign in to the same account.
2. **Copy your Linux client public key:**
   ```bash
   ./target/release/guissh
   ```
   Click **Copy SSH Public Key** (or run `./target/release/guissh --print-id`).
3. **Set up the Windows Host** (open **PowerShell as Administrator** in `OpenSandbox`):
   ```powershell
   # Authorize your Linux key (paste the ssh-ed25519 string)
   .\target\release\guisshd.exe --authorize "ssh-ed25519 AAAA... guissh"

   # Allow UDP port 21118 in Windows Firewall
   New-NetFirewallRule -DisplayName "GUI-SSH" -Direction Inbound -Protocol UDP -LocalPort 21118 -Action Allow

   # Install as a boot-time SYSTEM task (starts automatically at every boot/login screen)
   .\target\release\guisshd.exe --install
   ```
   *(Make sure `guissh.exe` is closed on the Windows host so `guisshd.exe` owns UDP port `21118`.)*
4. **Connect from Linux:**
   - Open `./target/release/guissh`.
   - Enter the Windows **Tailscale IP** (`100.x.y.z`) in **Remote ID or IP**.
   - Leave **Access PIN** blank (your SSH key authenticates automatically).
   - Select **60 FPS (SolidWorks)** → **Save Computer** → **Connect**.

---

## Other Modes

### 1. Quick All-in-One GUI Mode (with Access PIN)
Just double-click `guissh` / `guissh.exe` on both machines:
- The left panel (**This Computer**) shows your **ID**, persistent **Access PIN**, and **Local IP**.
- The right panel (**Connect to Remote Computer**) connects with **ID/IP + PIN** in one click.

### 2. Self-Hosted Relay (Without Tailscale)
On any VPS with a public IP (open **TCP `21116`**):
```bash
./guissh-relay --listen 0.0.0.0:21116
```
Then pass `--relay <VPS_IP>:21116` to `guisshd --install` and enter `<VPS_IP>:21116` in the `guissh` **Relay** field.

### 3. Linux Host Boot-Time Service
```bash
sudo ./target/release/guisshd --authorize "ssh-ed25519 AAAA... guissh"
sudo ./target/release/guisshd --install
```

---

## Viewer Controls & Shortcuts

| Control | Action |
| :--- | :--- |
| **`F11`** | Toggle Fullscreen mode |
| **`Ctrl+Q`** | Exit Fullscreen mode (keeps `Esc` free for SolidWorks) |
| **`CAD Orbit`** | Toggle relative mouse deltas for 3D viewport rotation |
| **`⊞ Win`** | Send Windows/Super key to open the remote Start menu |
| **`Ctrl+Alt+Del`** | Send Secure Attention Sequence |
| **`Refresh`** | Force an immediate keyframe |

---

## Troubleshooting

- **Windows blocks unsigned `.exe` (`os error 4551` / Smart App Control):** If Windows 11 Smart App Control is in enforcement mode, turn it off in *Windows Security → App & browser control → Smart App Control settings* before building/running unsigned binaries, or sign the binaries with a trusted code-signing certificate.
- **Port `21118` busy:** Do not run `guissh.exe` and `guisshd.exe` at the same time on the same host machine—close `guissh.exe` when `guisshd.exe` is installed.
- **Black screen or low FPS:** Ensure `ffmpeg` (`ffmpeg.exe` on Windows) is on `PATH` and up to date; `guisshd` automatically falls back to GDI on `Winlogon`/Lock screens and `DirtyTilesZstd` if `ffmpeg` is missing.
