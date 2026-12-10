use anyhow::{Context, Result};
use clap::Parser;
use guissh_capture::{
    detect_best_h264_encoder, DirtyTileEncoder, H264PipeEncoder, PlatformCapturer,
    PlatformInputInjector,
};
use guissh_proto::{
    default_config_dir, load_authorized_keys, read_framed, write_framed, ControlMessage,
    IdentityKeypair, RelayMessage, VideoCodec, VideoPacket,
};
use guissh_transport::{
    connect_relay_signaling, discover_local_addrs, host_authenticate, make_server_endpoint,
    recv_relay_msg, send_relay_msg,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

#[derive(Parser, Debug)]
#[command(name = "guisshd", about = "Pre-login GUI-SSH Host Daemon (Windows Session 0 / Linux systemd)")]
struct Args {
    /// Listen address for direct QUIC connections
    #[arg(long, default_value = "0.0.0.0:21118")]
    listen: SocketAddr,

    /// Optional relay server address (e.g. relay.yourdomain.com:21116) for WAN access from anywhere
    #[arg(long)]
    relay: Option<String>,

    /// Install as a boot-time system service (systemd on Linux, LocalSystem service on Windows)
    #[arg(long)]
    install: bool,

    /// Uninstall the system service
    #[arg(long)]
    uninstall: bool,

    /// Print this host's PeerId and Ed25519 public key
    #[arg(long)]
    print_id: bool,

    /// Authorize an ssh-ed25519 public key (string or path to .pub file)
    #[arg(long)]
    authorize: Option<String>,

    /// Development only: allow any valid Ed25519 client key without authorized_keys check
    #[arg(long)]
    allow_any_key: bool,

    /// Internal flag: run directly in the active Windows console session
    #[arg(long, hide = true)]
    console_agent: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("guisshd=info,guissh_capture=info,guissh_transport=info,info")
        .init();

    let args = Args::parse();
    let cfg_dir = default_config_dir();
    let kp = Arc::new(IdentityKeypair::load_or_generate(&cfg_dir, "host_ed25519")?);

    if args.print_id {
        println!("Host PeerId : {}", kp.peer_id);
        println!("Config Dir  : {}", cfg_dir.display());
        println!("Public Key  : {}", kp.to_openssh_pub("guisshd"));
        return Ok(());
    }

    if let Some(ref key_arg) = args.authorize {
        authorize_key(&cfg_dir, key_arg)?;
        return Ok(());
    }

    if args.install {
        install_service(args.relay.as_deref(), args.listen)?;
        return Ok(());
    }

    if args.uninstall {
        uninstall_service()?;
        return Ok(());
    }

    #[cfg(target_os = "windows")]
    if !args.console_agent && guissh_capture::windows::current_session_id() == 0 {
        info!("running in Windows Session 0; supervising active console session agent");
        let mut extra = format!("--listen {}", args.listen);
        if let Some(ref r) = args.relay {
            extra.push_str(&format!(" --relay {r}"));
        }
        if args.allow_any_key {
            extra.push_str(" --allow-any-key");
        }
        guissh_capture::windows::run_session0_supervisor(&extra)?;
        return Ok(());
    }

    info!("guisshd starting | Host PeerId: {}", kp.peer_id);
    info!("listening for QUIC on {}", args.listen);

    let endpoint = make_server_endpoint(args.listen)?;

    // Spawn relay registration task if configured for WAN access
    if let Some(relay_addr) = args.relay.clone() {
        let kp_relay = kp.clone();
        let port = args.listen.port();
        tokio::spawn(async move {
            loop {
                if let Err(e) = run_relay_registration(&relay_addr, &kp_relay, port).await {
                    warn!("relay registration error: {e}; retrying in 5s");
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    while let Some(incoming) = endpoint.accept().await {
        let kp = kp.clone();
        let cfg_dir = cfg_dir.clone();
        let allow_any = args.allow_any_key;

        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let remote = conn.remote_address();
                    info!("incoming QUIC connection from {}", remote);
                    if let Err(e) = handle_client(conn, &kp, &cfg_dir, allow_any).await {
                        warn!("session {} ended: {e:#}", remote);
                    }
                }
                Err(e) => warn!("QUIC handshake failed: {e}"),
            }
        });
    }

    Ok(())
}

async fn run_relay_registration(relay_addr: &str, kp: &IdentityKeypair, port: u16) -> Result<()> {
    let mut stream = connect_relay_signaling(relay_addr).await?;
    let local_addrs = discover_local_addrs(port);
    let signature = kp.sign(kp.peer_id.0.as_bytes());

    send_relay_msg(
        &mut stream,
        &RelayMessage::RegisterHost {
            peer_id: kp.peer_id.clone(),
            pub_key: kp.verifying.to_bytes(),
            local_addrs,
            signature,
        },
    )
    .await?;

    loop {
        tokio::select! {
            res = recv_relay_msg(&mut stream) => {
                match res? {
                    RelayMessage::RegisterAck { observed_public_addr } => {
                        info!("registered with relay {} (public addr: {})", relay_addr, observed_public_addr);
                    }
                    RelayMessage::PunchInfo { peer_id, public_addr, local_addrs, .. } => {
                        info!("WAN connect request from {} (public={}, local={:?})", peer_id, public_addr, local_addrs);
                        // Send UDP hole-punch probes toward client endpoints
                        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
                            for addr in std::iter::once(public_addr).chain(local_addrs.into_iter()) {
                                let _ = sock.send_to(b"GUISSH_PUNCH", addr);
                            }
                        }
                    }
                    RelayMessage::ConnectError(e) => warn!("relay error: {e}"),
                    _ => {}
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(20)) => {
                send_relay_msg(&mut stream, &RelayMessage::KeepAlive).await?;
            }
        }
    }
}

async fn handle_client(
    conn: quinn::Connection,
    kp: &IdentityKeypair,
    cfg_dir: &PathBuf,
    allow_any_key: bool,
) -> Result<()> {
    let (mut send, mut recv) = conn.accept_bi().await.context("accept control stream")?;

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
        None,
        allow_any_key,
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
    info!("authenticated client | codec={:?} fps={}", active_codec, target_fps);

    let disp = displays.first().cloned().context("no displays found")?;
    let injector = Arc::new(Mutex::new(PlatformInputInjector::new(
        disp.width as i32,
        disp.height as i32,
    )));
    let force_keyframe = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let send = Arc::new(Mutex::new(send));

    // Input receiver task
    let inj_clone = injector.clone();
    let kf_clone = force_keyframe.clone();
    let send_pong = send.clone();
    let input_task = tokio::spawn(async move {
        while let Ok(msg) = read_framed::<_, ControlMessage>(&mut recv).await {
            match msg {
                ControlMessage::Input(ev) => {
                    if matches!(ev, guissh_proto::InputEvent::RequestKeyframe) {
                        kf_clone.store(true, std::sync::atomic::Ordering::Relaxed);
                    } else {
                        inj_clone.lock().await.handle_input(&ev);
                    }
                }
                ControlMessage::Ping(ts) => {
                    let mut s = send_pong.lock().await;
                    let _ = write_framed(&mut *s, &ControlMessage::Pong(ts)).await;
                }
                _ => {}
            }
        }
    });

    // Screen capture & encode loop (runs on blocking thread so it never stalls Tokio)
    let frame_interval = Duration::from_micros(1_000_000 / target_fps as u64);
    let send_video = send.clone();
    let kf_flag = force_keyframe.clone();

    let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<VideoPacket>(8);
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop_flag.clone();

    let capture_thread = std::thread::spawn(move || {
        let mut cap = match PlatformCapturer::connect() {
            Ok(c) => c,
            Err(e) => {
                error!("capture thread init failed: {e}");
                return;
            }
        };
        let mut tile_enc = DirtyTileEncoder::new();
        let mut h264_enc: Option<H264PipeEncoder> = None;
        let start = Instant::now();
        let seq = Arc::new(std::sync::atomic::AtomicU64::new(0));

        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            let tick = Instant::now();
            if kf_flag.swap(false, std::sync::atomic::Ordering::Relaxed) {
                tile_enc.force_keyframe();
                // Restart H.264 encoder to emit a fresh SPS/PPS/IDR keyframe
                h264_enc = None;
            }

            let (bgra, w, h) = match cap.capture_bgra() {
                Ok(f) => f,
                Err(e) => {
                    warn!("capture error (reconnecting display): {e}");
                    std::thread::sleep(Duration::from_millis(250));
                    if let Ok(new_cap) = PlatformCapturer::connect() {
                        cap = new_cap;
                    }
                    continue;
                }
            };
            if bgra.is_empty() {
                continue;
            }

            let ts_us = start.elapsed().as_micros() as u64;

            match active_codec {
                VideoCodec::H264AnnexB => {
                    if h264_enc.is_none() {
                        let tx_h264 = frame_tx.clone();
                        let seq_h264 = seq.clone();
                        let stop_h264 = stop_c.clone();
                        let start_h264 = start;
                        h264_enc = H264PipeEncoder::spawn_with_callback(w, h, target_fps, move |annex_b| {
                            if stop_h264.load(std::sync::atomic::Ordering::Relaxed) || annex_b.is_empty() {
                                return;
                            }
                            let s = seq_h264.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                            let _ = tx_h264.blocking_send(VideoPacket::H264Frame {
                                seq: s,
                                timestamp_us: start_h264.elapsed().as_micros() as u64,
                                width: w,
                                height: h,
                                is_keyframe: s == 1,
                                annex_b,
                            });
                        })
                        .ok();
                    }
                    if let Some(ref mut enc) = h264_enc {
                        if let Err(e) = enc.push_bgra(&bgra) {
                            warn!("h264 push error: {e}");
                            h264_enc = None;
                        }
                    } else if let Ok(Some(pkt)) = tile_enc.encode(&bgra, w, h, ts_us) {
                        if frame_tx.blocking_send(pkt).is_err() {
                            break;
                        }
                    }
                }
                _ => {
                    if let Ok(Some(pkt)) = tile_enc.encode(&bgra, w, h, ts_us) {
                        if frame_tx.blocking_send(pkt).is_err() {
                            break;
                        }
                    }
                }
            };

            let elapsed = tick.elapsed();
            if elapsed < frame_interval {
                std::thread::sleep(frame_interval - elapsed);
            }
        }
        info!("capture thread exited cleanly");
    });

    while let Some(pkt) = frame_rx.recv().await {
        let mut s = send_video.lock().await;
        if let Err(e) = write_framed(&mut *s, &ControlMessage::Video(pkt)).await {
            error!("send video packet failed: {e}");
            break;
        }
    }

    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    input_task.abort();
    let _ = capture_thread.join();
    Ok(())
}

fn authorize_key(cfg_dir: &PathBuf, key_arg: &str) -> Result<()> {
    fs::create_dir_all(cfg_dir)?;
    let line = if PathBuf::from(key_arg).exists() {
        fs::read_to_string(key_arg)?
    } else {
        key_arg.to_string()
    };
    if guissh_proto::parse_openssh_ed25519(&line).is_none() {
        anyhow::bail!("invalid ssh-ed25519 public key");
    }
    let auth_path = cfg_dir.join("authorized_keys");
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&auth_path)?;
    writeln!(f, "{}", line.trim())?;
    println!("Authorized key added to {}", auth_path.display());
    Ok(())
}

fn install_service(relay: Option<&str>, listen: SocketAddr) -> Result<()> {
    let exe = std::env::current_exe()?;
    let relay_flag = relay
        .map(|r| format!(" --relay {r}"))
        .unwrap_or_default();

    #[cfg(target_os = "linux")]
    {
        let unit = format!(
            "[Unit]\n\
             Description=GUI-SSH Pre-Login Remote Desktop Daemon\n\
             After=network-online.target display-manager.service\n\
             Wants=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             User=root\n\
             ExecStart={} --listen {}{}\n\
             Restart=always\n\
             RestartSec=2\n\n\
             [Install]\n\
             WantedBy=multi-user.target\n",
            exe.display(),
            listen,
            relay_flag
        );
        let unit_path = "/etc/systemd/system/guisshd.service";
        fs::write(unit_path, unit)
            .context("write /etc/systemd/system/guisshd.service (run with sudo)")?;
        std::process::Command::new("systemctl")
            .args(["daemon-reload"])
            .status()?;
        std::process::Command::new("systemctl")
            .args(["enable", "--now", "guisshd"])
            .status()?;
        println!("Installed and started systemd service: {unit_path}");
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=GUI-SSH",
                "dir=in",
                "action=allow",
                "protocol=UDP",
                &format!("localport={}", listen.port()),
                "profile=any",
            ])
            .status();

        let bin_cmd = format!("\"{}\" --listen {}{}", exe.display(), listen, relay_flag);
        let status = std::process::Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                "guisshd",
                "/TR",
                &bin_cmd,
                "/SC",
                "ONSTART",
                "/RU",
                "SYSTEM",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .status()?;
        if !status.success() {
            anyhow::bail!("schtasks /Create failed (run PowerShell as Administrator)");
        }
        let run_status = std::process::Command::new("schtasks")
            .args(["/Run", "/TN", "guisshd"])
            .status()?;
        if !run_status.success() {
            anyhow::bail!("schtasks /Run failed");
        }
        println!("Installed and started boot-time SYSTEM task: guisshd (UDP {} open on all profiles)", listen.port());
        Ok(())
    }
}

fn uninstall_service() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", "guisshd"])
            .status();
        let _ = fs::remove_file("/etc/systemd/system/guisshd.service");
        let _ = std::process::Command::new("systemctl")
            .args(["daemon-reload"])
            .status();
        println!("Uninstalled guisshd systemd service.");
    }
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("schtasks")
            .args(["/End", "/TN", "guisshd"])
            .status();
        let _ = std::process::Command::new("schtasks")
            .args(["/Delete", "/TN", "guisshd", "/F"])
            .status();
        println!("Uninstalled guisshd Windows boot task.");
    }
    Ok(())
}

