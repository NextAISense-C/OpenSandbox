use anyhow::Result;
use clap::Parser;
use guissh_proto::{read_framed, verify_ed25519_signature, write_framed, PeerId, RelayMessage};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing::{info, warn};

#[derive(Parser, Debug)]
#[command(name = "guissh-relay", about = "Rendezvous & NAT-traversal relay server for guissh")]
struct Args {
    #[arg(long, default_value = "0.0.0.0:21116")]
    listen: SocketAddr,
}

struct RegisteredHost {
    peer_id: PeerId,
    public_addr: SocketAddr,
    local_addrs: Vec<SocketAddr>,
    tx: mpsc::UnboundedSender<RelayMessage>,
}

struct RelayState {
    hosts: RwLock<HashMap<PeerId, RegisteredHost>>,
    sessions: RwLock<HashMap<u64, (mpsc::UnboundedSender<RelayMessage>, mpsc::UnboundedSender<RelayMessage>)>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("guissh_relay=info,info")
        .init();

    let args = Args::parse();
    let listener = TcpListener::bind(args.listen).await?;
    info!("guissh-relay listening on {}", args.listen);

    let state = Arc::new(RelayState {
        hosts: RwLock::new(HashMap::new()),
        sessions: RwLock::new(HashMap::new()),
    });

    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, peer_addr, state).await {
                warn!("relay connection {} closed: {e}", peer_addr);
            }
        });
    }
}

async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<RelayState>,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::unbounded_channel::<RelayMessage>();

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_framed(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });

    let mut registered_id: Option<PeerId> = None;

    while let Ok(msg) = read_framed::<_, RelayMessage>(&mut reader).await {
        match msg {
            RelayMessage::RegisterHost {
                peer_id,
                pub_key,
                local_addrs,
                signature,
            } => {
                // Verify that the host actually owns the Ed25519 private key for this PeerId
                let derived = PeerId::from_verifying_key(
                    &ed25519_dalek::VerifyingKey::from_bytes(&pub_key)?,
                );
                if derived != peer_id {
                    let _ = tx.send(RelayMessage::ConnectError("PeerId/key mismatch".into()));
                    break;
                }
                if verify_ed25519_signature(&pub_key, peer_id.0.as_bytes(), &signature).is_err() {
                    let _ = tx.send(RelayMessage::ConnectError("invalid host signature".into()));
                    break;
                }

                info!("registered host {} at {}", peer_id, peer_addr);
                let host = RegisteredHost {
                    peer_id: peer_id.clone(),
                    public_addr: peer_addr,
                    local_addrs,
                    tx: tx.clone(),
                };
                state.hosts.write().await.insert(peer_id.clone(), host);
                registered_id = Some(peer_id);
                let _ = tx.send(RelayMessage::RegisterAck {
                    observed_public_addr: peer_addr,
                });
            }
            RelayMessage::ConnectRequest {
                target_peer_id,
                client_peer_id,
                client_local_addrs,
            } => {
                let target = {
                    let hosts = state.hosts.read().await;
                    hosts.get(&target_peer_id).map(|h| {
                        (
                            h.peer_id.clone(),
                            h.public_addr,
                            h.local_addrs.clone(),
                            h.tx.clone(),
                        )
                    })
                };

                if let Some((host_id, host_pub, host_locals, host_tx)) = target {
                    let session_id: u64 = rand::random();
                    state
                        .sessions
                        .write()
                        .await
                        .insert(session_id, (tx.clone(), host_tx.clone()));

                    // Notify host about client endpoints
                    let _ = host_tx.send(RelayMessage::PunchInfo {
                        peer_id: client_peer_id,
                        public_addr: peer_addr,
                        local_addrs: client_local_addrs,
                        relay_session_id: session_id,
                    });

                    // Notify client about host endpoints
                    let _ = tx.send(RelayMessage::PunchInfo {
                        peer_id: host_id,
                        public_addr: host_pub,
                        local_addrs: host_locals,
                        relay_session_id: session_id,
                    });
                } else {
                    let _ = tx.send(RelayMessage::ConnectError(format!(
                        "host {} is offline or not registered",
                        target_peer_id
                    )));
                }
            }
            RelayMessage::RelayPacket {
                session_id,
                payload,
            } => {
                let sessions = state.sessions.read().await;
                if let Some((tx_a, tx_b)) = sessions.get(&session_id) {
                    let forward = RelayMessage::RelayPacket {
                        session_id,
                        payload,
                    };
                    if tx_a.same_channel(&tx) {
                        let _ = tx_b.send(forward);
                    } else {
                        let _ = tx_a.send(forward);
                    }
                }
            }
            RelayMessage::StatusQuery { peer_ids } => {
                let hosts = state.hosts.read().await;
                let online: Vec<PeerId> = peer_ids
                    .into_iter()
                    .filter(|id| hosts.contains_key(id))
                    .collect();
                let _ = tx.send(RelayMessage::StatusResult { online });
            }
            RelayMessage::KeepAlive => {}
            _ => {}
        }
    }

    if let Some(id) = registered_id {
        state.hosts.write().await.remove(&id);
        info!("host {} disconnected", id);
    }
    writer_task.abort();
    Ok(())
}

