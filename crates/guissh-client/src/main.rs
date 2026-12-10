use anyhow::{Context, Result};
use clap::Parser;
use eframe::egui;
use guissh_capture::{
    detect_best_h264_encoder, has_ffmpeg, DirtyTileDecoder, DirtyTileEncoder, H264PipeDecoder,
    H264PipeEncoder, PlatformCapturer, PlatformInputInjector,
};
use guissh_proto::{
    default_config_dir, load_authorized_keys, read_framed, write_framed, ControlMessage,
    IdentityKeypair, InputEvent, MouseButton, PeerId, RelayMessage, VideoCodec, VideoPacket,
};
use guissh_transport::{
    client_authenticate, connect_relay_signaling, discover_local_addrs, host_authenticate,
    make_client_endpoint, make_server_endpoint, recv_relay_msg, send_relay_msg,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "guissh", about = "GUI-SSH Remote Desktop (All-in-One Host & Viewer)")]
struct Args {
    /// Optional direct host address or PeerId
    target: Option<String>,

    /// Remote host PeerId when connecting via relay
    #[arg(long)]
    peer: Option<String>,

    /// Relay server address (e.g. 152.59.184.23:21116)
    #[arg(long)]
    relay: Option<String>,

    /// Target FPS (default 60 for SolidWorks / 3D CAD)
    #[arg(long, default_value = "60")]
    fps: u32,

    /// Print PeerId and ssh-ed25519 public key
    #[arg(long)]
    print_id: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
enum ConnectMode {
    DirectIp,
    RelayPeer,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedHost {
    label: String,
    mode: ConnectMode,
    direct_addr: String,
    peer_id: String,
    relay_addr: String,
    pin: String,
    fps: u32,
}

struct SharedState {
    rgba: Vec<u8>,
    width: u32,
    height: u32,
    dirty: bool,
    status: String,
    connected: bool,
    connecting: bool,
    error_msg: Option<String>,
    fps_rx: f32,
    rtt_ms: Option<u32>,
}

impl Default for SharedState {
    fn default() -> Self {
        Self {
            rgba: Vec::new(),
            width: 0,
            height: 0,
            dirty: false,
            status: "Ready".into(),
            connected: false,
            connecting: false,
            error_msg: None,
            fps_rx: 0.0,
            rtt_ms: None,
        }
    }
}

struct HostStatus {
    listening: bool,
    relay_online: bool,
    status_text: String,
    active_pin: String,
}

fn generate_pin() -> String {
    let n: u32 = rand::Rng::gen_range(&mut rand::thread_rng(), 100_000..999_999);
    n.to_string()
}

fn load_or_create_pin(cfg_dir: &PathBuf) -> String {
    let p = cfg_dir.join("host_pin.txt");
    if let Ok(raw) = fs::read_to_string(&p) {
        let trimmed = raw.trim();
        if trimmed.len() == 6 && trimmed.chars().all(|c| c.is_ascii_digit()) {
            return trimmed.to_string();
        }
    }
    let pin = generate_pin();
    let _ = fs::create_dir_all(cfg_dir);
    let _ = fs::write(&p, &pin);
    pin
}

fn save_pin(cfg_dir: &PathBuf, pin: &str) {
    let _ = fs::create_dir_all(cfg_dir);
    let _ = fs::write(cfg_dir.join("host_pin.txt"), pin);
}
fn saved_hosts_path(cfg_dir: &PathBuf) -> PathBuf {
    cfg_dir.join("saved_hosts_v2.bin")
}

fn load_saved_hosts(cfg_dir: &PathBuf) -> Vec<SavedHost> {
    let p = saved_hosts_path(cfg_dir);
    if let Ok(bytes) = fs::read(p) {
        if let Ok(list) = bincode::deserialize::<Vec<SavedHost>>(&bytes) {
            return list;
        }
    }
    Vec::new()
}

fn save_hosts_to_disk(cfg_dir: &PathBuf, hosts: &[SavedHost]) {
    let _ = fs::create_dir_all(cfg_dir);
    if let Ok(bytes) = bincode::serialize(hosts) {
        let _ = fs::write(saved_hosts_path(cfg_dir), bytes);
    }
}

fn parse_direct_addr(raw: &str) -> Result<SocketAddr> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let with_port = format!("{trimmed}:21118");
    with_port
        .parse::<SocketAddr>()
        .with_context(|| format!("Invalid address '{trimmed}'"))
}

fn looks_like_ip_or_addr(raw: &str) -> bool {
    let t = raw.trim();
    t.parse::<SocketAddr>().is_ok()
        || t.parse::<std::net::IpAddr>().is_ok()
        || t.contains('.')
        || t.contains(':')
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("guissh=info,guissh_transport=info,guissh_capture=info,info")
        .init();

    let args = Args::parse();
    let cfg_dir = default_config_dir();
    let kp = Arc::new(IdentityKeypair::load_or_generate(&cfg_dir, "client_ed25519")?);

    if args.print_id {
        println!("Device PeerId : {}", kp.peer_id);
        println!("Public Key    : {}", kp.to_openssh_pub("guissh"));
        return Ok(());
    }

    let shared = Arc::new(Mutex::new(SharedState::default()));
    let saved_hosts = load_saved_hosts(&cfg_dir);

    let initial_pin = load_or_create_pin(&cfg_dir);
    let host_status = Arc::new(Mutex::new(HostStatus {
        listening: false,
        relay_online: false,
        status_text: "Starting local host...".into(),
        active_pin: initial_pin.clone(),
    }));

    let local_ips = discover_local_addrs(21118);
    let local_ip_display = local_ips
        .first()
        .map(|a| a.to_string())
        .unwrap_or_else(|| "0.0.0.0:21118".into());

    let default_relay = args
        .relay
        .clone()
        .or_else(|| {
            saved_hosts
                .first()
                .map(|h| h.relay_addr.clone())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    // Start embedded Host listener immediately so this PC can receive connections right from the Home screen
    let host_kp = kp.clone();
    let host_cfg = cfg_dir.clone();
    let host_st = host_status.clone();
    let relay_for_host = default_relay.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("host tokio runtime");
        rt.block_on(async move {
            run_embedded_host(host_kp, host_cfg, host_st, relay_for_host).await;
        });
    });

    let initial_target = args.target.clone().or(args.peer.clone()).unwrap_or_default();

    let mut app = ViewerApp {
        cfg_dir,
        kp,
        shared,
        host_status,
        local_ip_display,
        input_tx: None,
        stop_tx: None,
        texture: None,
        cad_orbit_mode: false,
        fullscreen: false,
        last_mouse_pos: None,
        prev_modifiers: egui::Modifiers::default(),
        label_input: "Workstation".into(),
        target_input: initial_target.clone(),
        pin_input: String::new(),
        relay_input: default_relay,
        fps_input: args.fps,
        saved_hosts,
        online_peers: Arc::new(Mutex::new(HashSet::new())),
        last_status_poll: None,
        copied_id: false,
        copied_key: false,
    };

    if !initial_target.is_empty() {
        app.start_connection();
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 740.0])
            .with_min_inner_size([760.0, 540.0])
            .with_title("GUI-SSH Remote Desktop"),
        ..Default::default()
    };

    eframe::run_native(
        "GUI-SSH Remote Desktop",
        native_options,
        Box::new(move |_cc| Ok(Box::new(app))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    Ok(())
}

async fn run_embedded_host(
    kp: Arc<IdentityKeypair>,
    cfg_dir: PathBuf,
    host_status: Arc<Mutex<HostStatus>>,
    relay_addr: String,
) {
    let bind_addr: SocketAddr = "0.0.0.0:21118".parse().unwrap();
    let endpoint = match make_server_endpoint(bind_addr) {
        Ok(ep) => {
            if let Ok(mut hs) = host_status.lock() {
                hs.listening = true;
                hs.status_text = "Ready (Listening on port 21118)".into();
            }
            ep
        }
        Err(e) => {
            if let Ok(mut hs) = host_status.lock() {
                hs.listening = false;
                hs.status_text = format!("Port 21118 busy ({e})");
            }
            return;
        }
    };

    if !relay_addr.trim().is_empty() {
        let kp_r = kp.clone();
        let hs_r = host_status.clone();
        let r_addr = relay_addr.trim().to_string();
        tokio::spawn(async move {
            loop {
                if let Ok(mut stream) = connect_relay_signaling(&r_addr).await {
                    let sig = kp_r.sign(kp_r.peer_id.0.as_bytes());
                    let locals = discover_local_addrs(21118);
                    if send_relay_msg(
                        &mut stream,
                        &RelayMessage::RegisterHost {
                            peer_id: kp_r.peer_id.clone(),
                            pub_key: kp_r.verifying.to_bytes(),
                            local_addrs: locals,
                            signature: sig,
                        },
                    )
                    .await
                    .is_ok()
                    {
                        if let Ok(mut hs) = hs_r.lock() {
                            hs.relay_online = true;
                        }
                        while let Ok(msg) = recv_relay_msg(&mut stream).await {
                            if let RelayMessage::PunchInfo {
                                public_addr,
                                local_addrs,
                                ..
                            } = msg
                            {
                                if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                                    for a in std::iter::once(public_addr).chain(local_addrs) {
                                        let _ = sock.send_to(b"GUISSH_PUNCH", a);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Ok(mut hs) = hs_r.lock() {
                    hs.relay_online = false;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    while let Some(incoming) = endpoint.accept().await {
        let kp = kp.clone();
        let cfg_dir = cfg_dir.clone();
        let host_status = host_status.clone();
        tokio::spawn(async move {
            if let Ok(conn) = incoming.await {
                if let Err(e) = handle_embedded_host_client(conn, &kp, &cfg_dir, &host_status).await
                {
                    warn!("embedded host session ended: {e:#}");
                }
            }
        });
    }
}

async fn handle_embedded_host_client(
    conn: quinn::Connection,
    kp: &IdentityKeypair,
    cfg_dir: &PathBuf,
    host_status: &Arc<Mutex<HostStatus>>,
) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await?;
    let capturer_probe = PlatformCapturer::connect().context("initialize screen capturer")?;
    let displays = capturer_probe.displays();
    let session_state = capturer_probe.session_state();
    drop(capturer_probe);

    let mut auth_paths = vec![cfg_dir.join("authorized_keys")];
    if let Some(home) = dirs::home_dir() {
        auth_paths.push(home.join(".ssh/authorized_keys"));
        auth_paths.push(home.join(".guissh/authorized_keys"));
    }
    let authorized_keys = load_authorized_keys(&auth_paths);
    let current_pin = host_status
        .lock()
        .map(|s| s.active_pin.clone())
        .unwrap_or_default();

    let supported_codec = if detect_best_h264_encoder().is_some() {
        VideoCodec::H264AnnexB
    } else {
        VideoCodec::DirtyTilesZstd
    };

    let auth_resp = host_authenticate(
        &mut send,
        &mut recv,
        kp,
        &authorized_keys,
        Some(&current_pin),
        false,
        session_state,
        displays.clone(),
        supported_codec,
    )
    .await?;

    let active_codec = if auth_resp.preferred_codec == VideoCodec::H264AnnexB
        && detect_best_h264_encoder().is_some()
    {
        VideoCodec::H264AnnexB
    } else {
        VideoCodec::DirtyTilesZstd
    };

    let target_fps = auth_resp.target_fps.clamp(10, 120);
    let disp = displays.first().cloned().context("no displays")?;
    let injector = Arc::new(tokio::sync::Mutex::new(PlatformInputInjector::new(
        disp.width as i32,
        disp.height as i32,
    )));
    let force_kf = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let send = Arc::new(tokio::sync::Mutex::new(send));

    let inj_c = injector.clone();
    let kf_c = force_kf.clone();
    let send_p = send.clone();
    let input_task = tokio::spawn(async move {
        while let Ok(msg) = read_framed::<_, ControlMessage>(&mut recv).await {
            match msg {
                ControlMessage::Input(ev) => {
                    if matches!(ev, InputEvent::RequestKeyframe) {
                        kf_c.store(true, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        inj_c.lock().await.handle_input(&ev);
                    }
                }
                ControlMessage::Ping(ts) => {
                    let mut s = send_p.lock().await;
                    let _ = write_framed(&mut *s, &ControlMessage::Pong(ts)).await;
                }
                _ => {}
            }
        }
    });

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<VideoPacket>(8);
    let interval = Duration::from_micros(1_000_000 / target_fps as u64);
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop_flag.clone();

    let cap_thread = std::thread::spawn(move || {
        let Ok(mut cap) = PlatformCapturer::connect() else {
            return;
        };
        let mut enc = DirtyTileEncoder::new();
        let mut h264_enc: Option<H264PipeEncoder> = None;
        let start = Instant::now();
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(0));
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            let tick = Instant::now();
            if kf_c_load(&force_kf) {
                enc.force_keyframe();
                h264_enc = None;
            }
            if let Ok((bgra, w, h)) = cap.capture_bgra() {
                if !bgra.is_empty() {
                    let ts_us = start.elapsed().as_micros() as u64;
                    match active_codec {
                        VideoCodec::H264AnnexB => {
                            if h264_enc.is_none() {
                                let tx_h = frame_tx.clone();
                                let seq_h = seq.clone();
                                let stop_h = stop_c.clone();
                                h264_enc = H264PipeEncoder::spawn_with_callback(w, h, target_fps, move |annex_b| {
                                    if stop_h.load(std::sync::atomic::Ordering::Relaxed) || annex_b.is_empty() {
                                        return;
                                    }
                                    let s = seq_h.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                                    let _ = tx_h.blocking_send(VideoPacket::H264Frame {
                                        seq: s,
                                        timestamp_us: start.elapsed().as_micros() as u64,
                                        width: w,
                                        height: h,
                                        is_keyframe: s == 1,
                                        annex_b,
                                    });
                                })
                                .ok();
                            }
                            if let Some(ref mut he) = h264_enc {
                                if he.push_bgra(&bgra).is_err() {
                                    h264_enc = None;
                                }
                            } else if let Ok(Some(pkt)) = enc.encode(&bgra, w, h, ts_us) {
                                if frame_tx.blocking_send(pkt).is_err() {
                                    break;
                                }
                            }
                        }
                        _ => {
                            if let Ok(Some(pkt)) = enc.encode(&bgra, w, h, ts_us) {
                                if frame_tx.blocking_send(pkt).is_err() {
                                    break;
                                }
                            }
                        }
                    };
                }
            }
            let elapsed = tick.elapsed();
            if elapsed < interval {
                std::thread::sleep(interval - elapsed);
            }
        }
    });

    while let Some(pkt) = frame_rx.recv().await {
        let mut s = send.lock().await;
        if write_framed(&mut *s, &ControlMessage::Video(pkt)).await.is_err() {
            break;
        }
    }

    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    input_task.abort();
    let _ = cap_thread.join();
    Ok(())
}

fn kf_c_load(flag: &std::sync::atomic::AtomicBool) -> bool {
    flag.swap(false, std::sync::atomic::Ordering::Relaxed)
}

async fn resolve_target_addr(
    target_raw: &str,
    relay_raw: &str,
    kp: &IdentityKeypair,
) -> Result<(SocketAddr, Option<PeerId>)> {
    if looks_like_ip_or_addr(target_raw) {
        let addr = parse_direct_addr(target_raw)?;
        return Ok((addr, None));
    }

    let target_peer = PeerId::normalize(target_raw);
    let relay = relay_raw.trim();
    if relay.is_empty() {
        anyhow::bail!("Enter a Relay Server (e.g. 152.59.184.23:21116) to connect by Peer ID, or enter the target PC's IP address directly.");
    }
    let mut stream = connect_relay_signaling(relay).await?;
    let local_addrs = discover_local_addrs(0);

    send_relay_msg(
        &mut stream,
        &RelayMessage::ConnectRequest {
            target_peer_id: target_peer.clone(),
            client_peer_id: kp.peer_id.clone(),
            client_local_addrs: local_addrs,
        },
    )
    .await?;

    match recv_relay_msg(&mut stream).await? {
        RelayMessage::PunchInfo {
            public_addr,
            local_addrs,
            ..
        } => {
            let chosen = local_addrs.into_iter().next().unwrap_or(public_addr);
            Ok((chosen, Some(target_peer)))
        }
        RelayMessage::ConnectError(e) => anyhow::bail!("Relay: {e}"),
        other => anyhow::bail!("Unexpected relay message: {other:?}"),
    }
}

async fn run_network_loop(
    target_raw: String,
    relay_raw: String,
    pin_raw: String,
    kp: Arc<IdentityKeypair>,
    target_fps: u32,
    shared: Arc<Mutex<SharedState>>,
    mut input_rx: mpsc::UnboundedReceiver<InputEvent>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let (target, expected_peer) = resolve_target_addr(&target_raw, &relay_raw, &kp).await?;

    info!("connecting QUIC to {}", target);
    if let Ok(mut s) = shared.lock() {
        s.status = format!("Connecting to {target}...");
    }

    let endpoint = make_client_endpoint("0.0.0.0:0".parse()?)?;
    let conn = endpoint.connect(target, "guissh.local")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    let pin_opt = if pin_raw.trim().is_empty() {
        None
    } else {
        Some(pin_raw.trim().to_string())
    };

    let preferred_codec = if has_ffmpeg() {
        VideoCodec::H264AnnexB
    } else {
        VideoCodec::DirtyTilesZstd
    };

    let (challenge, auth_res) = client_authenticate(
        &mut send,
        &mut recv,
        &kp,
        expected_peer.as_ref(),
        preferred_codec,
        target_fps,
        pin_opt,
    )
    .await?;

    if let Ok(mut s) = shared.lock() {
        s.connected = true;
        s.connecting = false;
        s.error_msg = None;
        s.status = format!(
            "Connected ({}, {:?})",
            challenge.session_state, auth_res.active_codec
        );
    }

    let send = Arc::new(tokio::sync::Mutex::new(send));
    let send_in = send.clone();
    let send_task = tokio::spawn(async move {
        while let Some(ev) = input_rx.recv().await {
            if write_framed(&mut *send_in.lock().await, &ControlMessage::Input(ev))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let epoch = Instant::now();
    let send_ping = send.clone();
    let ping_task = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let ts = epoch.elapsed().as_millis() as u64;
            if write_framed(&mut *send_ping.lock().await, &ControlMessage::Ping(ts))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let mut tile_decoder = DirtyTileDecoder::new();
    let mut h264_decoder: Option<H264PipeDecoder> = None;
    let mut frame_count = 0u32;
    let mut fps_timer = Instant::now();

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            res = read_framed::<_, ControlMessage>(&mut recv) => {
                let msg = res?;
                match msg {
                    ControlMessage::Pong(sent_ts) => {
                        let now_ts = epoch.elapsed().as_millis() as u64;
                        let rtt = now_ts.saturating_sub(sent_ts) as u32;
                        if let Ok(mut sf) = shared.lock() {
                            sf.rtt_ms = Some(rtt);
                        }
                    }
                    ControlMessage::Video(pkt) => {
                    match pkt {
                        VideoPacket::KeyFrame { .. } | VideoPacket::DeltaTiles { .. } => {
                            if tile_decoder.apply(&pkt).unwrap_or(false) {
                                frame_count += 1;
                                let elapsed = fps_timer.elapsed();
                                let fps = if elapsed >= Duration::from_secs(1) {
                                    let f = frame_count as f32 / elapsed.as_secs_f32();
                                    frame_count = 0;
                                    fps_timer = Instant::now();
                                    Some(f)
                                } else {
                                    None
                                };
                                if let Ok(mut sf) = shared.lock() {
                                    if sf.rgba.len() != tile_decoder.rgba.len() {
                                        sf.rgba.resize(tile_decoder.rgba.len(), 0);
                                    }
                                    sf.rgba.copy_from_slice(&tile_decoder.rgba);
                                    sf.width = tile_decoder.width;
                                    sf.height = tile_decoder.height;
                                    sf.dirty = true;
                                    if let Some(v) = fps {
                                        sf.fps_rx = v;
                                    }
                                }
                            }
                        }
                        VideoPacket::H264Frame { width, height, annex_b, .. } => {
                            if h264_decoder.as_ref().map(|d| (d.width, d.height)) != Some((width, height)) {
                                let shared_cb = shared.clone();
                                let fc = Arc::new(std::sync::atomic::AtomicU32::new(0));
                                let ft = Arc::new(Mutex::new(Instant::now()));
                                h264_decoder = H264PipeDecoder::spawn_with_callback(width, height, move |rgba| {
                                    let count = fc.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                                    let fps = {
                                        let mut t = ft.lock().unwrap();
                                        let elapsed = t.elapsed();
                                        if elapsed >= Duration::from_secs(1) {
                                            let f = count as f32 / elapsed.as_secs_f32();
                                            fc.store(0, std::sync::atomic::Ordering::Relaxed);
                                            *t = Instant::now();
                                            Some(f)
                                        } else {
                                            None
                                        }
                                    };
                                    if let Ok(mut sf) = shared_cb.lock() {
                                        sf.rgba = rgba;
                                        sf.width = width;
                                        sf.height = height;
                                        sf.dirty = true;
                                        if let Some(v) = fps {
                                            sf.fps_rx = v;
                                        }
                                    }
                                })
                                .ok();
                            }
                            if let Some(ref mut dec) = h264_decoder {
                                if dec.push_annex_b(&annex_b).is_err() {
                                    h264_decoder = None;
                                }
                            }
                        }
                        _ => {}
                    }
                    }
                    _ => {}
                }
            }
        }
    }

    ping_task.abort();
    send_task.abort();
    conn.close(0u32.into(), b"user disconnected");
    Ok(())
}

struct ViewerApp {
    cfg_dir: PathBuf,
    kp: Arc<IdentityKeypair>,
    shared: Arc<Mutex<SharedState>>,
    host_status: Arc<Mutex<HostStatus>>,
    local_ip_display: String,
    input_tx: Option<mpsc::UnboundedSender<InputEvent>>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    texture: Option<egui::TextureHandle>,
    cad_orbit_mode: bool,
    fullscreen: bool,
    last_mouse_pos: Option<egui::Pos2>,
    prev_modifiers: egui::Modifiers,

    label_input: String,
    target_input: String,
    pin_input: String,
    relay_input: String,
    fps_input: u32,
    saved_hosts: Vec<SavedHost>,
    online_peers: Arc<Mutex<HashSet<String>>>,
    last_status_poll: Option<Instant>,
    copied_id: bool,
    copied_key: bool,
}

impl ViewerApp {
    fn start_connection(&mut self) {
        self.disconnect();

        let (input_tx, input_rx) = mpsc::unbounded_channel::<InputEvent>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        self.input_tx = Some(input_tx);
        self.stop_tx = Some(stop_tx);
        self.texture = None;

        if let Ok(mut s) = self.shared.lock() {
            s.connecting = true;
            s.connected = false;
            s.error_msg = None;
            s.status = "Connecting...".into();
        }

        let target = self.target_input.clone();
        let relay = self.relay_input.clone();
        let pin = self.pin_input.clone();
        let kp = self.kp.clone();
        let fps = self.fps_input;
        let shared = self.shared.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                if let Err(e) =
                    run_network_loop(target, relay, pin, kp, fps, shared.clone(), input_rx, stop_rx)
                        .await
                {
                    if let Ok(mut s) = shared.lock() {
                        s.connecting = false;
                        s.connected = false;
                        s.error_msg = Some(format!("{e:#}"));
                        s.status = "Disconnected".into();
                    }
                } else if let Ok(mut s) = shared.lock() {
                    s.connecting = false;
                    s.connected = false;
                    s.status = "Disconnected".into();
                }
            });
        });
    }

    fn disconnect(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        self.input_tx = None;
        if let Ok(mut s) = self.shared.lock() {
            s.connected = false;
            s.connecting = false;
            s.status = "Ready".into();
        }
    }

    fn poll_saved_statuses(&mut self) {
        let now = Instant::now();
        if let Some(last) = self.last_status_poll {
            if now.duration_since(last) < Duration::from_secs(8) {
                return;
            }
        }
        self.last_status_poll = Some(now);

        let mut by_relay: std::collections::HashMap<String, Vec<PeerId>> =
            std::collections::HashMap::new();
        for h in &self.saved_hosts {
            if h.mode == ConnectMode::RelayPeer && !h.relay_addr.trim().is_empty() && !h.peer_id.trim().is_empty() {
                by_relay
                    .entry(h.relay_addr.trim().to_string())
                    .or_default()
                    .push(PeerId::normalize(&h.peer_id));
            }
        }
        if by_relay.is_empty() {
            return;
        }

        let online_peers = self.online_peers.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                let mut found = HashSet::new();
                for (relay, peer_ids) in by_relay {
                    if let Ok(mut stream) = connect_relay_signaling(&relay).await {
                        if send_relay_msg(&mut stream, &RelayMessage::StatusQuery { peer_ids }).await.is_ok() {
                            if let Ok(RelayMessage::StatusResult { online }) = recv_relay_msg(&mut stream).await {
                                for p in online {
                                    found.insert(p.0);
                                }
                            }
                        }
                    }
                }
                if let Ok(mut guard) = online_peers.lock() {
                    *guard = found;
                }
            });
        });
    }

    fn save_current_host(&mut self) {
        let is_ip = looks_like_ip_or_addr(&self.target_input);
        let host = SavedHost {
            label: if self.label_input.trim().is_empty() {
                self.target_input.trim().to_string()
            } else {
                self.label_input.trim().to_string()
            },
            mode: if is_ip {
                ConnectMode::DirectIp
            } else {
                ConnectMode::RelayPeer
            },
            direct_addr: if is_ip {
                self.target_input.trim().to_string()
            } else {
                String::new()
            },
            peer_id: if !is_ip {
                self.target_input.trim().to_string()
            } else {
                String::new()
            },
            relay_addr: self.relay_input.trim().to_string(),
            pin: self.pin_input.trim().to_string(),
            fps: self.fps_input,
        };
        self.saved_hosts.push(host);
        save_hosts_to_disk(&self.cfg_dir, &self.saved_hosts);
    }

    fn render_launcher(&mut self, ctx: &egui::Context, status: &str, connecting: bool, error_msg: Option<&str>) {
        let (host_listening, relay_online, host_status_text, active_pin) = {
            let hs = self.host_status.lock().unwrap();
            (hs.listening, hs.relay_online, hs.status_text.clone(), hs.active_pin.clone())
        };

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(12.0);
            ui.vertical_centered(|ui| {
                ui.heading(egui::RichText::new("GUI-SSH Remote Desktop").size(26.0).strong());
                ui.label(
                    egui::RichText::new("Share this PC or connect to another Windows/Linux PC in one click")
                        .weak(),
                );
            });
            ui.add_space(16.0);

            ui.columns(2, |cols| {
                // LEFT: THIS COMPUTER (ALL DETAILS ON HOME PAGE)
                egui::Frame::group(cols[0].style())
                    .inner_margin(16.0)
                    .show(&mut cols[0], |ui| {
                        ui.heading("This Computer (Allow Access)");
                        ui.add_space(8.0);

                        let dot_color = if host_listening {
                            egui::Color32::LIGHT_GREEN
                        } else {
                            egui::Color32::YELLOW
                        };
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("●").color(dot_color));
                            ui.label(&host_status_text);
                            if relay_online {
                                ui.label(egui::RichText::new("(Relay Online)").color(egui::Color32::LIGHT_GREEN));
                            }
                        });
                        ui.add_space(12.0);

                        ui.label(egui::RichText::new("Your ID (give this to connect):").weak());
                        ui.horizontal(|ui| {
                            ui.heading(egui::RichText::new(&self.kp.peer_id.0).size(22.0).strong());
                            if ui.button("Copy ID").clicked() {
                                ctx.copy_text(self.kp.peer_id.0.clone());
                                self.copied_id = true;
                            }
                            if self.copied_id {
                                ui.label(egui::RichText::new("Copied!").color(egui::Color32::LIGHT_GREEN));
                            }
                        });

                        ui.add_space(10.0);
                        ui.label(egui::RichText::new("Access PIN (one-click login):").weak());
                        ui.horizontal(|ui| {
                            ui.heading(egui::RichText::new(&active_pin).size(22.0).strong());
                            if ui.button("New PIN").clicked() {
                                let new_pin = generate_pin();
                                save_pin(&self.cfg_dir, &new_pin);
                                if let Ok(mut hs) = self.host_status.lock() {
                                    hs.active_pin = new_pin;
                                }
                            }
                        });

                        ui.add_space(10.0);
                        ui.label(format!("Local IP: {}", self.local_ip_display));

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Copy SSH Public Key").clicked() {
                                ctx.copy_text(self.kp.to_openssh_pub("guissh"));
                                self.copied_key = true;
                            }
                            if self.copied_key {
                                ui.label(egui::RichText::new("Copied!").color(egui::Color32::LIGHT_GREEN));
                            }
                        });
                    });

                // RIGHT: CONNECT TO REMOTE COMPUTER + SAVED COMPUTERS
                egui::Frame::group(cols[1].style())
                    .inner_margin(16.0)
                    .show(&mut cols[1], |ui| {
                        ui.heading("Connect to Remote Computer");
                        ui.add_space(10.0);

                        egui::Grid::new("connect_grid")
                            .num_columns(2)
                            .spacing([10.0, 10.0])
                            .show(ui, |ui| {
                                ui.label("Remote ID or IP:");
                                ui.text_edit_singleline(&mut self.target_input);
                                ui.end_row();

                                ui.label("Access PIN:");
                                ui.text_edit_singleline(&mut self.pin_input);
                                ui.end_row();

                                ui.label("Relay (if remote):");
                                ui.text_edit_singleline(&mut self.relay_input);
                                ui.end_row();

                                ui.label("Name (to save):");
                                ui.text_edit_singleline(&mut self.label_input);
                                ui.end_row();

                                ui.label("Frame Rate:");
                                ui.horizontal(|ui| {
                                    ui.selectable_value(&mut self.fps_input, 30, "30 FPS");
                                    ui.selectable_value(&mut self.fps_input, 60, "60 FPS (SolidWorks)");
                                });
                                ui.end_row();
                            });

                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            let btn_label = if connecting { "Connecting..." } else { "Connect" };
                            let connect_btn = egui::Button::new(
                                egui::RichText::new(btn_label).size(16.0).strong(),
                            )
                            .min_size(egui::vec2(140.0, 38.0));

                            if ui.add_enabled(!connecting && !self.target_input.trim().is_empty(), connect_btn).clicked() {
                                self.start_connection();
                            }

                            if ui.button("Save Computer").clicked() && !self.target_input.trim().is_empty() {
                                self.save_current_host();
                            }
                        });

                        ui.add_space(8.0);
                        ui.label(format!("Status: {status}"));
                        if let Some(err) = error_msg {
                            ui.label(
                                egui::RichText::new(format!("Error: {err}"))
                                    .color(egui::Color32::from_rgb(255, 110, 110)),
                            );
                        }

                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.strong("Saved Computers");
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button("Refresh").clicked() {
                                    self.last_status_poll = None;
                                    self.poll_saved_statuses();
                                }
                            });
                        });

                        if self.saved_hosts.is_empty() {
                            ui.label(egui::RichText::new("No saved computers yet.").small().weak());
                        } else {
                            let online_snapshot = self.online_peers.lock().unwrap().clone();
                            let mut connect_idx = None;
                            let mut delete_idx = None;
                            for (i, h) in self.saved_hosts.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.strong(&h.label);
                                    if h.mode == ConnectMode::RelayPeer {
                                        let norm = PeerId::normalize(&h.peer_id).0;
                                        if online_snapshot.contains(&norm) {
                                            ui.label(egui::RichText::new("● Online").small().color(egui::Color32::LIGHT_GREEN));
                                        } else {
                                            ui.label(egui::RichText::new("● Offline").small().color(egui::Color32::GRAY));
                                        }
                                    }
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if ui.button("×").clicked() {
                                            delete_idx = Some(i);
                                        }
                                        if ui.button("Connect").clicked() {
                                            connect_idx = Some(i);
                                        }
                                    });
                                });
                            }
                            if let Some(i) = delete_idx {
                                self.saved_hosts.remove(i);
                                save_hosts_to_disk(&self.cfg_dir, &self.saved_hosts);
                            }
                            if let Some(i) = connect_idx {
                                let h = self.saved_hosts[i].clone();
                                self.target_input = if h.mode == ConnectMode::DirectIp {
                                    h.direct_addr
                                } else {
                                    h.peer_id
                                };
                                self.relay_input = h.relay_addr;
                                self.pin_input = h.pin;
                                self.fps_input = h.fps;
                                self.start_connection();
                            }
                        }
                    });
            });
        });
    }
}

impl eframe::App for ViewerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let (status, connected, connecting, error_msg, fps_rx, rtt_ms, width, height) = {
            let mut sf = self.shared.lock().unwrap();
            if sf.dirty && sf.width > 0 && sf.height > 0 {
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [sf.width as usize, sf.height as usize],
                    &sf.rgba,
                );
                match &mut self.texture {
                    Some(tex) => tex.set(image, egui::TextureOptions::LINEAR),
                    None => {
                        self.texture = Some(ctx.load_texture(
                            "remote_screen",
                            image,
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                }
                sf.dirty = false;
            }
            (
                sf.status.clone(),
                sf.connected,
                sf.connecting,
                sf.error_msg.clone(),
                sf.fps_rx,
                sf.rtt_ms,
                sf.width,
                sf.height,
            )
        };

        if connected || connecting {
            ctx.request_repaint();
        }

        if !connected && !connecting {
            if self.fullscreen {
                self.fullscreen = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::CursorGrab(egui::CursorGrab::None));
            }
            self.poll_saved_statuses();
            self.render_launcher(ctx, &status, connecting, error_msg.as_deref());
            return;
        }

        // Fullscreen toggle shortcuts: F11 or Ctrl+Q to exit fullscreen
        let mut toggle_fs = false;
        ctx.input(|i| {
            if i.key_pressed(egui::Key::F11) {
                toggle_fs = true;
            }
            if self.fullscreen && i.modifiers.ctrl && i.key_pressed(egui::Key::Q) {
                toggle_fs = true;
            }
        });
        if toggle_fs {
            self.fullscreen = !self.fullscreen;
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
            ctx.send_viewport_cmd(egui::ViewportCommand::CursorGrab(if self.fullscreen {
                egui::CursorGrab::Confined
            } else {
                egui::CursorGrab::None
            }));
        }

        if !self.fullscreen {
            egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("← Disconnect").clicked() {
                        self.disconnect();
                    }
                    ui.separator();
                    ui.label(egui::RichText::new("● Connected").strong().color(egui::Color32::LIGHT_GREEN));
                    ui.label(format!("({status})"));
                    ui.separator();

                    let (sig_text, sig_color) = match rtt_ms {
                        Some(ms) if ms < 40 => (format!("▂▄▆█ Excellent ({ms} ms)"), egui::Color32::LIGHT_GREEN),
                        Some(ms) if ms < 100 => (format!("▂▄▆ Good ({ms} ms)"), egui::Color32::from_rgb(160, 230, 120)),
                        Some(ms) => (format!("▂▄ Weak ({ms} ms)"), egui::Color32::YELLOW),
                        None => ("▂▄▆ Measuring...".to_string(), egui::Color32::GRAY),
                    };
                    ui.label(egui::RichText::new(sig_text).color(sig_color));
                    ui.separator();
                    ui.label(format!("{width}x{height} | {fps_rx:.1} FPS"));
                    ui.separator();
                    ui.checkbox(&mut self.cad_orbit_mode, "CAD Orbit");
                    if let Some(tx) = &self.input_tx {
                        if ui.button("⊞ Win").clicked() {
                            let _ = tx.send(InputEvent::Key {
                                scancode: 0,
                                key_name: "MetaLeft".into(),
                                pressed: true,
                            });
                            let _ = tx.send(InputEvent::Key {
                                scancode: 0,
                                key_name: "MetaLeft".into(),
                                pressed: false,
                            });
                        }
                        if ui.button("Ctrl+Alt+Del").clicked() {
                            let _ = tx.send(InputEvent::SendCtrlAltDel);
                        }
                        if ui.button("Refresh").clicked() {
                            let _ = tx.send(InputEvent::RequestKeyframe);
                        }
                    }
                    if ui.button("⛶ Fullscreen (F11)").clicked() {
                        self.fullscreen = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::CursorGrab(egui::CursorGrab::Confined));
                    }
                });
            });
        } else {
            egui::Area::new(egui::Id::new("fs_pill"))
                .anchor(egui::Align2::CENTER_TOP, [0.0, 6.0])
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("● Connected").small().color(egui::Color32::LIGHT_GREEN));
                            if let Some(ms) = rtt_ms {
                                ui.label(egui::RichText::new(format!("{ms} ms | {fps_rx:.0} FPS")).small());
                            }
                            if ui.small_button("Exit Fullscreen (Ctrl+Q / F11)").clicked() {
                                self.fullscreen = false;
                                ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
                                ctx.send_viewport_cmd(egui::ViewportCommand::CursorGrab(egui::CursorGrab::None));
                            }
                        });
                    });
                });
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(egui::Color32::BLACK))
            .show(ctx, |ui| {
                if let Some(tex) = &self.texture {
                    let avail = ui.available_size();
                    let tex_size = tex.size_vec2();
                    let scale = (avail.x / tex_size.x).min(avail.y / tex_size.y);
                    let draw_size = tex_size * scale;

                    let (rect, response) =
                        ui.allocate_exact_size(avail, egui::Sense::click_and_drag());
                    if response.clicked() || !ctx.wants_keyboard_input() {
                        response.request_focus();
                    }
                    let img_rect = egui::Rect::from_center_size(rect.center(), draw_size);
                    ui.painter().image(
                        tex.id(),
                        img_rect,
                        egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                        egui::Color32::WHITE,
                    );

                    self.forward_inputs(ctx, &response, img_rect);
                } else {
                    ui.centered_and_justified(|ui| {
                        ui.heading(format!("{status}"));
                    });
                }
            });
    }
}

impl ViewerApp {
    fn forward_inputs(
        &mut self,
        ctx: &egui::Context,
        response: &egui::Response,
        img_rect: egui::Rect,
    ) {
        let Some(tx) = &self.input_tx else {
            return;
        };

        if let Some(pos) = response.hover_pos() {
            if self.cad_orbit_mode {
                if let Some(prev) = self.last_mouse_pos {
                    let dx = (pos.x - prev.x) as i32;
                    let dy = (pos.y - prev.y) as i32;
                    if dx != 0 || dy != 0 {
                        let _ = tx.send(InputEvent::MouseMoveRel { dx, dy });
                    }
                }
                self.last_mouse_pos = Some(pos);
            } else if img_rect.contains(pos) {
                let x_norm = ((pos.x - img_rect.min.x) / img_rect.width()) as f64;
                let y_norm = ((pos.y - img_rect.min.y) / img_rect.height()) as f64;
                let _ = tx.send(InputEvent::MouseMoveAbs { x_norm, y_norm });
            }
        }

        let mut new_mods = self.prev_modifiers;
        ctx.input(|i| {
            new_mods = i.modifiers;
            for ev in &i.events {
                match ev {
                    egui::Event::PointerButton {
                        button, pressed, ..
                    } => {
                        let mb = match button {
                            egui::PointerButton::Primary => Some(MouseButton::Left),
                            egui::PointerButton::Secondary => Some(MouseButton::Right),
                            egui::PointerButton::Middle => Some(MouseButton::Middle),
                            egui::PointerButton::Extra1 => Some(MouseButton::Back),
                            egui::PointerButton::Extra2 => Some(MouseButton::Forward),
                        };
                        if let Some(b) = mb {
                            let _ = tx.send(InputEvent::MouseButton {
                                button: b,
                                pressed: *pressed,
                            });
                        }
                    }
                    egui::Event::MouseWheel { delta, .. } => {
                        let _ = tx.send(InputEvent::MouseWheel {
                            delta_x: delta.x / 40.0,
                            delta_y: delta.y / 40.0,
                        });
                    }
                    egui::Event::Key { key, pressed, .. } => {
                        let _ = tx.send(InputEvent::Key {
                            scancode: 0,
                            key_name: format!("{key:?}"),
                            pressed: *pressed,
                        });
                    }
                    _ => {}
                }
            }
        });

        // Forward modifier key transitions (Shift, Ctrl, Alt, Super/Win)
        let mod_checks = [
            (self.prev_modifiers.shift, new_mods.shift, "ShiftLeft"),
            (self.prev_modifiers.ctrl, new_mods.ctrl, "ControlLeft"),
            (self.prev_modifiers.alt, new_mods.alt, "AltLeft"),
            (self.prev_modifiers.mac_cmd || self.prev_modifiers.command && !new_mods.ctrl, new_mods.mac_cmd || new_mods.command && !new_mods.ctrl, "MetaLeft"),
        ];
        for (was, is, name) in mod_checks {
            if was != is {
                let _ = tx.send(InputEvent::Key {
                    scancode: 0,
                    key_name: name.to_string(),
                    pressed: is,
                });
            }
        }
        self.prev_modifiers = new_mods;
    }
}
