use anyhow::{Context, Result};
use guissh_proto::{
    verify_ed25519_signature, AuthChallenge, AuthResponse, AuthResult, ControlMessage,
    DisplayInfo, IdentityKeypair, PeerId, RelayMessage, VideoCodec, PROTOCOL_VERSION,
};
use quinn::{ClientConfig, Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;

pub const ALPN_GUISSH: &[u8] = b"guissh/1";

/// Generates an ephemeral TLS 1.3 certificate for QUIC transport.
/// Identity verification is enforced at the application layer via Ed25519 SSH-key challenge-response.
pub fn generate_self_signed_cert() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["guissh.local".to_string()])
        .context("generate self-signed cert")?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    Ok((vec![cert_der], key_der))
}

pub fn make_server_endpoint(bind_addr: SocketAddr) -> Result<Endpoint> {
    let (certs, key) = generate_self_signed_cert()?;
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    crypto.alpn_protocols = vec![ALPN_GUISSH.to_vec()];

    let mut server_config = ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(crypto)?,
    ));
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.initial_mtu(1200);
    transport.min_mtu(1200);
    // High-throughput stream windows for 60fps SolidWorks streaming
    transport.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(32 * 1024 * 1024));
    server_config.transport_config(Arc::new(transport));

    let endpoint = Endpoint::server(server_config, bind_addr)?;
    Ok(endpoint)
}

pub fn make_client_endpoint(bind_addr: SocketAddr) -> Result<Endpoint> {
    let crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerCertVerification))
        .with_no_client_auth();
    let mut crypto = crypto;
    crypto.alpn_protocols = vec![ALPN_GUISSH.to_vec()];

    let mut client_config = ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(crypto)?,
    ));
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    transport.keep_alive_interval(Some(Duration::from_secs(5)));
    transport.initial_mtu(1200);
    transport.min_mtu(1200);
    transport.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    transport.receive_window(quinn::VarInt::from_u32(32 * 1024 * 1024));
    client_config.transport_config(Arc::new(transport));

    let mut endpoint = Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(client_config);
    Ok(endpoint)
}

/// Performs host-side Ed25519 challenge-response authentication over a newly accepted QUIC stream.
pub async fn host_authenticate(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    host_kp: &IdentityKeypair,
    authorized_keys: &[[u8; 32]],
    expected_pin: Option<&str>,
    allow_any_key: bool,
    session_state: String,
    displays: Vec<DisplayInfo>,
    supported_codec: VideoCodec,
) -> Result<AuthResponse> {
    // Read client's 4-byte protocol version hello (which also materializes the QUIC bi-stream)
    let mut ver_buf = [0u8; 4];
    recv.read_exact(&mut ver_buf).await?;
    let client_ver = u32::from_be_bytes(ver_buf);
    if client_ver != PROTOCOL_VERSION {
        anyhow::bail!("unsupported client protocol version {client_ver}");
    }

    let mut nonce = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut nonce);

    let challenge = ControlMessage::AuthChallenge(AuthChallenge {
        protocol_version: PROTOCOL_VERSION,
        host_peer_id: host_kp.peer_id.clone(),
        host_pub_key: host_kp.verifying.to_bytes(),
        nonce,
        session_state,
    });
    guissh_proto::write_framed(send, &challenge).await?;

    let resp_msg: ControlMessage = guissh_proto::read_framed(recv).await?;
    let resp = match resp_msg {
        ControlMessage::AuthResponse(r) => r,
        _ => anyhow::bail!("expected AuthResponse"),
    };

    // Verify signature over (nonce || host_pub_key)
    let mut signed_payload = Vec::with_capacity(64);
    signed_payload.extend_from_slice(&nonce);
    signed_payload.extend_from_slice(host_kp.verifying.as_bytes());

    if let Err(e) = verify_ed25519_signature(&resp.client_pub_key, &signed_payload, &resp.signature)
    {
        let _ = guissh_proto::write_framed(
            send,
            &ControlMessage::AuthResult(AuthResult {
                accepted: false,
                reason: Some(format!("invalid signature: {e}")),
                active_codec: supported_codec,
                displays: vec![],
            }),
        )
        .await;
        anyhow::bail!("client signature verification failed");
    }

    let pin_allowed = match (expected_pin, resp.pin.as_deref()) {
        (Some(exp), Some(got)) if !exp.is_empty() => exp == got.trim(),
        _ => false,
    };
    let key_allowed = allow_any_key || authorized_keys.contains(&resp.client_pub_key) || pin_allowed;
    if !key_allowed {
        let client_id =
            PeerId::from_verifying_key(&ed25519_dalek::VerifyingKey::from_bytes(&resp.client_pub_key)?);
        let _ = guissh_proto::write_framed(
            send,
            &ControlMessage::AuthResult(AuthResult {
                accepted: false,
                reason: Some(format!(
                    "key not authorized (client PeerId: {client_id}). Add your .pub key to host authorized_keys"
                )),
                active_codec: supported_codec,
                displays: vec![],
            }),
        )
        .await;
        anyhow::bail!("unauthorized client key {client_id}");
    }

    let active_codec = match resp.preferred_codec {
        VideoCodec::DirtyTilesZstd => VideoCodec::DirtyTilesZstd,
        other => {
            if other == supported_codec {
                other
            } else {
                supported_codec
            }
        }
    };

    guissh_proto::write_framed(
        send,
        &ControlMessage::AuthResult(AuthResult {
            accepted: true,
            reason: None,
            active_codec,
            displays,
        }),
    )
    .await?;

    Ok(resp)
}

/// Performs client-side Ed25519 challenge-response authentication.
pub async fn client_authenticate(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    client_kp: &IdentityKeypair,
    expected_host_peer_id: Option<&PeerId>,
    preferred_codec: VideoCodec,
    target_fps: u32,
    pin: Option<String>,
) -> Result<(AuthChallenge, AuthResult)> {
    // Send 4-byte protocol version hello so QUIC materializes the bi-stream on the host
    use tokio::io::AsyncWriteExt;
    send.write_all(&PROTOCOL_VERSION.to_be_bytes()).await?;
    send.flush().await?;

    let msg: ControlMessage = guissh_proto::read_framed(recv).await?;
    let challenge = match msg {
        ControlMessage::AuthChallenge(c) => c,
        _ => anyhow::bail!("expected AuthChallenge"),
    };

    if let Some(expected) = expected_host_peer_id {
        if &challenge.host_peer_id != expected {
            anyhow::bail!(
                "host identity mismatch! expected {}, got {}",
                expected,
                challenge.host_peer_id
            );
        }
    }

    let mut signed_payload = Vec::with_capacity(64);
    signed_payload.extend_from_slice(&challenge.nonce);
    signed_payload.extend_from_slice(&challenge.host_pub_key);
    let signature = client_kp.sign(&signed_payload);

    guissh_proto::write_framed(
        send,
        &ControlMessage::AuthResponse(AuthResponse {
            client_pub_key: client_kp.verifying.to_bytes(),
            signature,
            preferred_codec,
            target_fps,
            pin,
        }),
    )
    .await?;

    let res_msg: ControlMessage = guissh_proto::read_framed(recv).await?;
    let res = match res_msg {
        ControlMessage::AuthResult(r) => r,
        _ => anyhow::bail!("expected AuthResult"),
    };
    if !res.accepted {
        anyhow::bail!(
            "authentication rejected: {}",
            res.reason.unwrap_or_else(|| "unknown".into())
        );
    }

    Ok((challenge, res))
}

/// Discovers local non-loopback IPv4/IPv6 addresses for LAN fast-path during WAN hole-punching.
pub fn discover_local_addrs(port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                out.push(SocketAddr::new(local.ip(), port));
            }
        }
    }
    out
}

/// Registers a host with the `guissh-relay` server over TCP signaling.
pub async fn connect_relay_signaling(relay_addr: &str) -> Result<TcpStream> {
    let stream = TcpStream::connect(relay_addr)
        .await
        .with_context(|| format!("connect to relay {relay_addr}"))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

pub async fn send_relay_msg(stream: &mut TcpStream, msg: &RelayMessage) -> Result<()> {
    guissh_proto::write_framed(stream, msg).await
}

pub async fn recv_relay_msg(stream: &mut TcpStream) -> Result<RelayMessage> {
    guissh_proto::read_framed(stream).await
}

#[derive(Debug)]
struct SkipServerCertVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerCertVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn quic_ed25519_auth_roundtrip() {
        let host_kp = IdentityKeypair::generate();
        let client_kp = IdentityKeypair::generate();
        let authorized = vec![client_kp.verifying.to_bytes()];

        let server_ep = make_server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let host_task = tokio::spawn(async move {
            let incoming = server_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let res = host_authenticate(
                &mut send,
                &mut recv,
                &host_kp,
                &authorized,
                None,
                false,
                "login-screen".into(),
                vec![DisplayInfo {
                    id: 0,
                    name: "DP-1".into(),
                    width: 1920,
                    height: 1080,
                    refresh_hz: 60,
                    is_primary: true,
                }],
                VideoCodec::DirtyTilesZstd,
            )
            .await;
            (res, conn)
        });

        let client_ep = make_client_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = client_ep.connect(server_addr, "guissh.local").unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let (challenge, res) = client_authenticate(
            &mut send,
            &mut recv,
            &client_kp,
            None,
            VideoCodec::DirtyTilesZstd,
            60,
            None,
        )
        .await
        .unwrap();

        assert!(res.accepted);
        assert_eq!(challenge.session_state, "login-screen");
        let (host_res, _host_conn) = host_task.await.unwrap();
        assert!(host_res.is_ok());
    }
}

