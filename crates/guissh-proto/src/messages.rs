use crate::keys::PeerId;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const PROTOCOL_VERSION: u32 = 1;

/// Video codec negotiated for the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoCodec {
    /// Lossless/Zstd-compressed dirty BGRA tiles (4:4:4 crisp CAD text/lines, zero C deps)
    DirtyTilesZstd,
    /// Hardware or software H.264 Annex-B stream (best for 60fps SolidWorks 3D orbit)
    H264AnnexB,
    /// Hardware HEVC Annex-B stream
    HevcAnnexB,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub refresh_hz: u32,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthChallenge {
    pub protocol_version: u32,
    pub host_peer_id: PeerId,
    pub host_pub_key: [u8; 32],
    pub nonce: [u8; 32],
    pub session_state: String, // e.g., "login-screen", "user:anurag", "locked"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub client_pub_key: [u8; 32],
    /// Ed25519 signature over (nonce || host_pub_key)
    pub signature: Vec<u8>,
    pub preferred_codec: VideoCodec,
    pub target_fps: u32,
    /// Optional 6-digit Access PIN shown on the host's Home screen
    pub pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResult {
    pub accepted: bool,
    pub reason: Option<String>,
    pub active_codec: VideoCodec,
    pub displays: Vec<DisplayInfo>,
}

/// A single dirty rectangle tile for lossless 4:4:4 CAD updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirtyTile {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    /// Zstd-compressed BGRA8 pixel data (width * height * 4 bytes uncompressed)
    pub zstd_bgra: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CursorShape {
    pub width: u32,
    pub height: u32,
    pub hot_x: i32,
    pub hot_y: i32,
    pub visible: bool,
    /// Raw RGBA8 pixels (empty if unchanged)
    pub rgba: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum VideoPacket {
    KeyFrame {
        seq: u64,
        timestamp_us: u64,
        width: u32,
        height: u32,
        codec: VideoCodec,
        payload: Vec<u8>,
    },
    DeltaTiles {
        seq: u64,
        timestamp_us: u64,
        width: u32,
        height: u32,
        tiles: Vec<DirtyTile>,
    },
    H264Frame {
        seq: u64,
        timestamp_us: u64,
        width: u32,
        height: u32,
        is_keyframe: bool,
        annex_b: Vec<u8>,
    },
    CursorUpdate {
        x: i32,
        y: i32,
        shape: Option<CursorShape>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InputEvent {
    /// Normalized absolute coordinates [0.0, 1.0] across the active display
    MouseMoveAbs { x_norm: f64, y_norm: f64 },
    /// Relative mouse delta (essential for 3D CAD orbit / locked cursor mode)
    MouseMoveRel { dx: i32, dy: i32 },
    MouseButton { button: MouseButton, pressed: bool },
    MouseWheel { delta_x: f32, delta_y: f32 },
    /// Hardware scancode + logical key name for cross-platform reliability
    Key {
        scancode: u32,
        key_name: String,
        pressed: bool,
    },
    /// Triggers Secure Attention Sequence (Ctrl+Alt+Del on Windows Winlogon)
    SendCtrlAltDel,
    /// Switch active monitor on multi-display host
    SelectDisplay { display_id: u32 },
    /// Request immediate IDR / full keyframe
    RequestKeyframe,
    /// Clipboard text synchronization
    ClipboardText(String),
}

/// Messages sent over the control stream between Host and Client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    AuthChallenge(AuthChallenge),
    AuthResponse(AuthResponse),
    AuthResult(AuthResult),
    Input(InputEvent),
    Video(VideoPacket),
    Ping(u64),
    Pong(u64),
    /// Optional interactive shell output / command over the same authenticated channel
    ShellOpen { cols: u16, rows: u16 },
    ShellData(Vec<u8>),
    ShellResize { cols: u16, rows: u16 },
    SessionChanged { state: String },
}

/// Signaling protocol for `guissh-relay` (Rendezvous + UDP Hole Punching + Relay).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RelayMessage {
    /// Host registers its PeerId and local LAN addresses with the relay
    RegisterHost {
        peer_id: PeerId,
        pub_key: [u8; 32],
        local_addrs: Vec<SocketAddr>,
        signature: Vec<u8>,
    },
    RegisterAck {
        observed_public_addr: SocketAddr,
    },
    /// Client asks relay to connect to a target Host PeerId
    ConnectRequest {
        target_peer_id: PeerId,
        client_peer_id: PeerId,
        client_local_addrs: Vec<SocketAddr>,
    },
    /// Relay informs both sides of each other's public + local endpoints for UDP hole-punching
    PunchInfo {
        peer_id: PeerId,
        public_addr: SocketAddr,
        local_addrs: Vec<SocketAddr>,
        relay_session_id: u64,
    },
    ConnectError(String),
    /// Fallback encrypted QUIC datagram/packet forwarding through the relay
    RelayPacket {
        session_id: u64,
        payload: Vec<u8>,
    },
    /// Query which host PeerIds are currently online on the relay
    StatusQuery {
        peer_ids: Vec<PeerId>,
    },
    StatusResult {
        online: Vec<PeerId>,
    },
    KeepAlive,
}

