# GUI-SSH (`guissh`)

Cross-platform, pre-login, low-latency GUI remote desktop over **QUIC + SSH Ed25519 authentication** — built for **Windows & Linux** multi-user systems and heavy 3D CAD workloads like **SolidWorks**.

## Architecture

- `guissh-proto`: Wire framing, Ed25519 SSH-key authentication (`ssh-ed25519` compatible), input/video/relay messages.
- `guissh-transport`: QUIC (`quinn` + TLS 1.3) transport with 16–32 MiB stream windows and Ed25519 challenge-response verification.
- `guissh-relay`: Standalone Rendezvous & NAT-traversal server (`--listen 0.0.0.0:21116`) for connecting from anywhere.
- `guissh-capture`:
  - **Windows**: `OpenInputDesktop` / `SetThreadDesktop` (Winlogon login screen, Lock screen, UAC, multi-user switching) + **DXGI Desktop Duplication** + `SendInput`.
  - **Linux**: Automatic active `DISPLAY` / `XAUTHORITY` discovery across GDM/SDDM/LightDM & user sessions + kernel `/dev/uinput` virtual keyboard/mouse.
  - **Codecs**: Crisp 4:4:4 lossless `DirtyTilesZstd` (sharp CAD text/wireframes) and GPU-accelerated `H264PipeEncoder` (`h264_nvenc` / `h264_qsv` / `h264_amf` / `h264_vaapi` / `libx264`).
- `guissh-host` (`guisshd`): Boot-time host daemon with `--install` (`systemd` on Linux, `LocalSystem` Windows Service on Windows).
- `guissh-client` (`guissh`): 60 FPS `eframe`/`egui` viewer with **CAD Relative Orbit** mode and **Ctrl+Alt+Del** support.

## Quick Start

### 1. Build
```bash
cargo build --release --workspace
```
Binaries are in `target/release/`:
- `guisshd` (Host daemon)
- `guissh` (GUI Client)
- `guissh-relay` (WAN Relay server)

### 2. Authorize your Client Key on the Host
On your client machine:
```bash
./guissh --print-id
# Copy the ssh-ed25519 ... line
```
On the target host (Windows or Linux):
```bash
sudo ./guisshd --authorize "ssh-ed25519 AAAA... guissh-client"
sudo ./guisshd --print-id
```

### 3. Install Host Daemon at Boot (Pre-Login / Multi-User)
**Linux (systemd root service):**
```bash
sudo ./guisshd --install --relay <RELAY_IP>:21116
```
**Windows (Administrator PowerShell — runs in Session 0 / Winlogon before login):**
```powershell
.\guisshd.exe --install --relay <RELAY_IP>:21116
```

### 4. Connect from Anywhere
- **Via Relay (WAN):**
  ```bash
  ./guissh --peer <HOST_PEER_ID> --relay <RELAY_IP>:21116 --fps 60
  ```
- **Direct LAN / VPN:**
  ```bash
  ./guissh <HOST_IP>:21118 --fps 60
  ```

