use anyhow::{Context, Result};
use clap::Parser;
use eframe::egui;
use guissh_capture::DirtyTileDecoder;
use guissh_proto::{
    default_config_dir, read_framed, write_framed, ControlMessage, IdentityKeypair, InputEvent,
    MouseButton, PeerId, RelayMessage, VideoCodec, VideoPacket,
};
use guissh_transport::{
    client_authenticate, connect_relay_signaling, discover_local_addrs, make_client_endpoint,
    recv_relay_msg, send_relay_msg,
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
#[command(name = "guissh", about = "GUI-SSH Remote Desktop Client")]
struct Args {
    /// Optional direct host address (e.g. 192.168.1.50 or 192.168.1.50:21118)
    target: Option<String>,

    /// Remote host PeerId when connecting via relay (accessible from anywhere)
    #[arg(long)]
    peer: Option<String>,

    /// Relay server address (e.g. relay.yourdomain.com:21116)
    #[arg(long)]
    relay: Option<String>,

    /// Target FPS (default 60 for SolidWorks / 3D CAD)
    #[arg(long, default_value = "60")]
    fps: u32,

    /// Print this client's PeerId and ssh-ed25519 public key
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
        }
    }
}

fn saved_hosts_path(cfg_dir: &PathBuf) -> PathBuf {
    cfg_dir.join("saved_hosts.bin")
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
    // Auto-append default port 21118 if user only typed an IP like "192.168.1.50"
    let with_port = format!("{trimmed}:21118");
    with_port
        .parse::<SocketAddr>()
        .with_context(|| format!("Invalid IP/address '{trimmed}'. Use e.g. 192.168.1.50 or 192.168.1.50:21118"))
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("guissh=info,guissh_transport=info,info")
        .init();

    let args = Args::parse();
    let cfg_dir = default_config_dir();
    let kp = Arc::new(IdentityKeypair::load_or_generate(&cfg_dir, "client_ed25519")?);

    if args.print_id {
        println!("Client PeerId : {}", kp.peer_id);
        println!("Public Key    : {}", kp.to_openssh_pub("guissh-client"));
        return Ok(());
    }

    let shared = Arc::new(Mutex::new(SharedState::default()));
    let saved_hosts = load_saved_hosts(&cfg_dir);

    let mut app = ViewerApp {
        cfg_dir,
        kp,
        shared,
        input_tx: None,
        stop_tx: None,
        texture: None,
        cad_orbit_mode: false,
        last_mouse_pos: None,
        // Launcher form state (default to Anywhere / Relay mode for remote access)
        mode: if args.target.is_some() {
            ConnectMode::DirectIp
        } else {
            ConnectMode::RelayPeer
        },
        label_input: "My Workstation".into(),
        direct_input: args.target.clone().unwrap_or_else(|| "127.0.0.1:21118".into()),
        peer_input: args.peer.clone().unwrap_or_default(),
        relay_input: args
            .relay
            .clone()
            .or_else(|| saved_hosts.first().map(|h| h.relay_addr.clone()).filter(|s| !s.is_empty()))
            .unwrap_or_default(),
        fps_input: args.fps,
        saved_hosts,
        online_peers: Arc::new(Mutex::new(HashSet::new())),
        last_status_poll: None,
        copied_feedback: false,
    };

    // If user passed CLI target or --peer, auto-connect immediately
    if args.target.is_some() || (args.peer.is_some() && args.relay.is_some()) {
        app.start_connection();
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 780.0])
            .with_min_inner_size([720.0, 520.0])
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

async fn resolve_target_addr(
    mode: &ConnectMode,
    direct_raw: &str,
    peer_raw: &str,
    relay_raw: &str,
    kp: &IdentityKeypair,
) -> Result<(SocketAddr, Option<PeerId>)> {
    match mode {
        ConnectMode::DirectIp => {
            let addr = parse_direct_addr(direct_raw)?;
            Ok((addr, None))
        }
        ConnectMode::RelayPeer => {
            let target_peer = PeerId::normalize(peer_raw);
            let relay = relay_raw.trim();
            if relay.is_empty() {
                anyhow::bail!("Please enter a Relay Server address (e.g. relay.example.com:21116)");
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
                RelayMessage::ConnectError(e) => anyhow::bail!("Relay error: {e}"),
                other => anyhow::bail!("Unexpected relay message: {other:?}"),
            }
        }
    }
}

async fn run_network_loop(
    mode: ConnectMode,
    direct_raw: String,
    peer_raw: String,
    relay_raw: String,
    kp: Arc<IdentityKeypair>,
    target_fps: u32,
    shared: Arc<Mutex<SharedState>>,
    mut input_rx: mpsc::UnboundedReceiver<InputEvent>,
    mut stop_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<()> {
    let (target, expected_peer) =
        resolve_target_addr(&mode, &direct_raw, &peer_raw, &relay_raw, &kp).await?;

    info!("connecting QUIC to {}", target);
    if let Ok(mut s) = shared.lock() {
        s.status = format!("Connecting to {target}...");
    }

    let endpoint = make_client_endpoint("0.0.0.0:0".parse()?)?;
    let conn = endpoint.connect(target, "guissh.local")?.await?;
    let (mut send, mut recv) = conn.open_bi().await?;

    let (challenge, _auth_res) = client_authenticate(
        &mut send,
        &mut recv,
        &kp,
        expected_peer.as_ref(),
        VideoCodec::DirtyTilesZstd,
        target_fps,
    )
    .await?;

    info!(
        "authenticated to host {} (state: {})",
        challenge.host_peer_id, challenge.session_state
    );
    if let Ok(mut s) = shared.lock() {
        s.connected = true;
        s.connecting = false;
        s.error_msg = None;
        s.status = format!("Connected ({})", challenge.session_state);
    }

    let send_task = tokio::spawn(async move {
        while let Some(ev) = input_rx.recv().await {
            if write_framed(&mut send, &ControlMessage::Input(ev))
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let mut decoder = DirtyTileDecoder::new();
    let mut frame_count = 0u32;
    let mut fps_timer = Instant::now();

    loop {
        tokio::select! {
            _ = &mut stop_rx => {
                break;
            }
            res = read_framed::<_, ControlMessage>(&mut recv) => {
                let msg = res?;
                match msg {
                    ControlMessage::Video(pkt) => {
                        if matches!(pkt, VideoPacket::KeyFrame { .. } | VideoPacket::DeltaTiles { .. }) {
                            if decoder.apply(&pkt).unwrap_or(false) {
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
                                    sf.rgba = decoder.rgba.clone();
                                    sf.width = decoder.width;
                                    sf.height = decoder.height;
                                    sf.dirty = true;
                                    if let Some(v) = fps {
                                        sf.fps_rx = v;
                                    }
                                }
                            }
                        }
                    }
                    ControlMessage::SessionChanged { state } => {
                        if let Ok(mut sf) = shared.lock() {
                            sf.status = format!("Connected ({state})");
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    send_task.abort();
    conn.close(0u32.into(), b"user disconnected");
    Ok(())
}

struct ViewerApp {
    cfg_dir: PathBuf,
    kp: Arc<IdentityKeypair>,
    shared: Arc<Mutex<SharedState>>,
    input_tx: Option<mpsc::UnboundedSender<InputEvent>>,
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    texture: Option<egui::TextureHandle>,
    cad_orbit_mode: bool,
    last_mouse_pos: Option<egui::Pos2>,

    // Launcher fields
    mode: ConnectMode,
    label_input: String,
    direct_input: String,
    peer_input: String,
    relay_input: String,
    fps_input: u32,
    saved_hosts: Vec<SavedHost>,
    online_peers: Arc<Mutex<HashSet<String>>>,
    last_status_poll: Option<Instant>,
    copied_feedback: bool,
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

        let mode = self.mode.clone();
        let direct = self.direct_input.clone();
        let peer = self.peer_input.clone();
        let relay = self.relay_input.clone();
        let kp = self.kp.clone();
        let fps = self.fps_input;
        let shared = self.shared.clone();

        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            rt.block_on(async move {
                if let Err(e) = run_network_loop(
                    mode, direct, peer, relay, kp, fps, shared.clone(), input_rx, stop_rx,
                )
                .await
                {
                    warn!("connection error: {e:#}");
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
        let host = SavedHost {
            label: if self.label_input.trim().is_empty() {
                "Saved PC".into()
            } else {
                self.label_input.trim().to_string()
            },
            mode: self.mode.clone(),
            direct_addr: self.direct_input.trim().to_string(),
            peer_id: self.peer_input.trim().to_string(),
            relay_addr: self.relay_input.trim().to_string(),
            fps: self.fps_input,
        };
        self.saved_hosts.push(host);
        save_hosts_to_disk(&self.cfg_dir, &self.saved_hosts);
    }

    fn render_launcher(&mut self, ctx: &egui::Context, status: &str, connecting: bool, error_msg: Option<&str>) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(16.0);
            ui.vertical_centered(|ui| {
                ui.heading(egui::RichText::new("GUI-SSH Remote Desktop").size(28.0).strong());
                ui.label(
                    egui::RichText::new("Fast, encrypted full-system access for Windows & Linux (Pre-login & CAD ready)")
                        .weak(),
                );
            });
            ui.add_space(20.0);

            egui::Frame::group(ui.style())
                .inner_margin(16.0)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("Your Device Key:");
                        ui.label(format!("ID {}", self.kp.peer_id));
                        if ui.button("Copy SSH Public Key").clicked() {
                            ctx.copy_text(self.kp.to_openssh_pub("guissh-client"));
                            self.copied_feedback = true;
                        }
                        if self.copied_feedback {
                            ui.label(egui::RichText::new("Copied!").color(egui::Color32::LIGHT_GREEN));
                        }
                    });
                    ui.label(
                        egui::RichText::new("Share this key once with the target PC (guisshd --authorize \"...\") to log in without passwords.")
                            .small()
                            .weak(),
                    );
                });

            ui.add_space(16.0);

            ui.columns(2, |cols| {
                // Left column: Connect Form
                egui::Frame::group(cols[0].style())
                    .inner_margin(16.0)
                    .show(&mut cols[0], |ui| {
                        ui.heading("Connect to a Computer");
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut self.mode, ConnectMode::DirectIp, "Direct IP / LAN");
                            ui.selectable_value(&mut self.mode, ConnectMode::RelayPeer, "Anywhere (Host ID + Relay)");
                        });
                        ui.add_space(10.0);

                        egui::Grid::new("connect_grid")
                            .num_columns(2)
                            .spacing([12.0, 10.0])
                            .show(ui, |ui| {
                                ui.label("Name (optional):");
                                ui.text_edit_singleline(&mut self.label_input);
                                ui.end_row();

                                match self.mode {
                                    ConnectMode::DirectIp => {
                                        ui.label("Host IP / Port:");
                                        ui.text_edit_singleline(&mut self.direct_input);
                                        ui.end_row();
                                    }
                                    ConnectMode::RelayPeer => {
                                        ui.label("Host Peer ID:");
                                        ui.text_edit_singleline(&mut self.peer_input);
                                        ui.end_row();

                                        ui.label("Relay Server:");
                                        ui.text_edit_singleline(&mut self.relay_input);
                                        ui.end_row();
                                    }
                                }

                                ui.label("Frame Rate:");
                                ui.horizontal(|ui| {
                                    ui.selectable_value(&mut self.fps_input, 30, "30 FPS");
                                    ui.selectable_value(&mut self.fps_input, 60, "60 FPS (SolidWorks)");
                                });
                                ui.end_row();
                            });

                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            let btn_label = if connecting { "Connecting..." } else { "Connect" };
                            let connect_btn = egui::Button::new(
                                egui::RichText::new(btn_label).size(16.0).strong(),
                            )
                            .min_size(egui::vec2(140.0, 38.0));

                            if ui.add_enabled(!connecting, connect_btn).clicked() {
                                self.start_connection();
                            }

                            if ui.button("Save Computer").clicked() {
                                self.save_current_host();
                            }
                        });

                        ui.add_space(10.0);
                        ui.label(format!("Status: {status}"));
                        if let Some(err) = error_msg {
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(format!("Error: {err}"))
                                    .color(egui::Color32::from_rgb(255, 110, 110)),
                            );
                        }
                    });

                // Right column: Saved Computers
                egui::Frame::group(cols[1].style())
                    .inner_margin(16.0)
                    .show(&mut cols[1], |ui| {
                    ui.horizontal(|ui| {
                        ui.heading("Saved Computers");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Refresh Status").clicked() {
                                self.last_status_poll = None;
                                self.poll_saved_statuses();
                            }
                        });
                    });
                    ui.add_space(8.0);
                    if self.saved_hosts.is_empty() {
                        ui.label(
                            egui::RichText::new("No saved computers yet. Fill in the details on the left and click \"Save Computer\" for 1-click login next time.")
                                .weak(),
                        );
                    } else {
                        let online_snapshot = self.online_peers.lock().unwrap().clone();
                        let mut connect_idx: Option<usize> = None;
                        let mut delete_idx: Option<usize> = None;
                        for (i, h) in self.saved_hosts.iter().enumerate() {
                            ui.horizontal(|ui| {
                                let desc = match h.mode {
                                    ConnectMode::DirectIp => h.direct_addr.clone(),
                                    ConnectMode::RelayPeer => format!("{} via {}", h.peer_id, h.relay_addr),
                                };
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.strong(&h.label);
                                        if h.mode == ConnectMode::RelayPeer {
                                            let norm = PeerId::normalize(&h.peer_id).0;
                                            if online_snapshot.contains(&norm) {
                                                ui.label(
                                                    egui::RichText::new("● Online")
                                                        .small()
                                                        .color(egui::Color32::LIGHT_GREEN),
                                                );
                                            } else {
                                                ui.label(
                                                    egui::RichText::new("● Offline")
                                                        .small()
                                                        .color(egui::Color32::GRAY),
                                                );
                                            }
                                        }
                                    });
                                    ui.label(egui::RichText::new(desc).small().weak());
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("Remove").clicked() {
                                        delete_idx = Some(i);
                                    }
                                    if ui.button("Connect").clicked() {
                                        connect_idx = Some(i);
                                    }
                                });
                            });
                            ui.separator();
                        }
                            if let Some(i) = delete_idx {
                                self.saved_hosts.remove(i);
                                save_hosts_to_disk(&self.cfg_dir, &self.saved_hosts);
                            }
                            if let Some(i) = connect_idx {
                                let h = self.saved_hosts[i].clone();
                                self.mode = h.mode;
                                self.label_input = h.label;
                                self.direct_input = h.direct_addr;
                                self.peer_input = h.peer_id;
                                self.relay_input = h.relay_addr;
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
        let (status, connected, connecting, error_msg, fps_rx, width, height) = {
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
                sf.width,
                sf.height,
            )
        };

        if connected || connecting {
            ctx.request_repaint();
        }

        if !connected && !connecting {
            self.poll_saved_statuses();
            self.render_launcher(ctx, &status, connecting, error_msg.as_deref());
            return;
        }

        egui::TopBottomPanel::top("toolbar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if ui.button("← Disconnect").clicked() {
                    self.disconnect();
                }
                ui.separator();
                ui.strong("GUI-SSH");
                ui.separator();
                ui.label(&status);
                ui.separator();
                ui.label(format!("{width}x{height} | {fps_rx:.1} FPS"));
                ui.separator();
                ui.checkbox(&mut self.cad_orbit_mode, "CAD Relative Orbit");
                if let Some(tx) = &self.input_tx {
                    if ui.button("Ctrl+Alt+Del").clicked() {
                        let _ = tx.send(InputEvent::SendCtrlAltDel);
                    }
                    if ui.button("Refresh Keyframe").clicked() {
                        let _ = tx.send(InputEvent::RequestKeyframe);
                    }
                }
            });
        });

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

        ctx.input(|i| {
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
    }
}
