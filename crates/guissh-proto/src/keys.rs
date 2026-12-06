use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// Short human-friendly peer/host ID derived from the Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PeerId(pub String);

impl PeerId {
    pub fn from_verifying_key(key: &VerifyingKey) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(key.as_bytes());
        let digest = hasher.finalize();
        // 16 hex chars (64 bits) formatted as xxxx-xxxx-xxxx-xxxx for easy typing
        let hex_str = hex::encode(&digest[..8]);
        let formatted = format!(
            "{}-{}-{}-{}",
            &hex_str[0..4],
            &hex_str[4..8],
            &hex_str[8..12],
            &hex_str[12..16]
        );
        Self(formatted)
    }

    pub fn normalize(raw: &str) -> Self {
        let clean: String = raw
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        if clean.len() == 16 {
            Self(format!(
                "{}-{}-{}-{}",
                &clean[0..4],
                &clean[4..8],
                &clean[8..12],
                &clean[12..16]
            ))
        } else {
            Self(raw.trim().to_lowercase())
        }
    }
}

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Manages Ed25519 identity keys compatible with SSH public key format (`guissh-ed25519` / `ssh-ed25519`).
pub struct IdentityKeypair {
    pub signing: SigningKey,
    pub verifying: VerifyingKey,
    pub peer_id: PeerId,
}

impl IdentityKeypair {
    pub fn generate() -> Self {
        let signing = SigningKey::generate(&mut OsRng);
        let verifying = signing.verifying_key();
        let peer_id = PeerId::from_verifying_key(&verifying);
        Self {
            signing,
            verifying,
            peer_id,
        }
    }

    pub fn load_or_generate(dir: &Path, name: &str) -> Result<Self> {
        fs::create_dir_all(dir).with_context(|| format!("create key dir {}", dir.display()))?;
        let priv_path = dir.join(format!("{name}.key"));
        let pub_path = dir.join(format!("{name}.pub"));

        if priv_path.exists() {
            let raw = fs::read_to_string(&priv_path)
                .with_context(|| format!("read {}", priv_path.display()))?;
            let bytes = B64
                .decode(raw.trim())
                .context("decode base64 ed25519 secret key")?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid ed25519 key length"))?;
            let signing = SigningKey::from_bytes(&arr);
            let verifying = signing.verifying_key();
            let peer_id = PeerId::from_verifying_key(&verifying);
            return Ok(Self {
                signing,
                verifying,
                peer_id,
            });
        }

        let kp = Self::generate();
        fs::write(&priv_path, B64.encode(kp.signing.to_bytes()))
            .with_context(|| format!("write {}", priv_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o600));
        }
        fs::write(&pub_path, format!("{}\n", kp.to_openssh_pub("guissh")))
            .with_context(|| format!("write {}", pub_path.display()))?;
        Ok(kp)
    }

    pub fn to_openssh_pub(&self, comment: &str) -> String {
        // Standard SSH wire format for ssh-ed25519:
        // string "ssh-ed25519" + string <32-byte key>
        let mut blob = Vec::with_capacity(4 + 11 + 4 + 32);
        blob.extend_from_slice(&(11u32).to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(self.verifying.as_bytes());
        format!("ssh-ed25519 {} {}", B64.encode(blob), comment)
    }

    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.signing.sign(msg).to_bytes().to_vec()
    }
}

pub fn verify_ed25519_signature(
    pub_key_bytes: &[u8; 32],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    let vk = VerifyingKey::from_bytes(pub_key_bytes).context("invalid ed25519 public key")?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid signature length"))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(msg, &sig)
        .context("ed25519 signature verification failed")
}

/// Parses an OpenSSH `ssh-ed25519 <base64> [comment]` line into a 32-byte Ed25519 public key.
pub fn parse_openssh_ed25519(line: &str) -> Option<[u8; 32]> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut parts = line.split_whitespace();
    let kind = parts.next()?;
    if kind != "ssh-ed25519" {
        return None;
    }
    let b64 = parts.next()?;
    let blob = B64.decode(b64).ok()?;
    // Expect: u32(11) "ssh-ed25519" u32(32) <32 bytes>
    if blob.len() < 4 + 11 + 4 + 32 {
        return None;
    }
    let key_type_len = u32::from_be_bytes(blob[0..4].try_into().ok()?) as usize;
    if key_type_len != 11 || &blob[4..15] != b"ssh-ed25519" {
        return None;
    }
    let key_len = u32::from_be_bytes(blob[15..19].try_into().ok()?) as usize;
    if key_len != 32 || blob.len() < 19 + 32 {
        return None;
    }
    blob[19..51].try_into().ok()
}

pub fn load_authorized_keys(paths: &[PathBuf]) -> Vec<[u8; 32]> {
    let mut keys = Vec::new();
    for p in paths {
        if let Ok(content) = fs::read_to_string(p) {
            for line in content.lines() {
                if let Some(k) = parse_openssh_ed25519(line) {
                    if !keys.contains(&k) {
                        keys.push(k);
                    }
                }
            }
        }
    }
    keys
}

pub fn default_config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(progdata) = std::env::var("ProgramData") {
            return PathBuf::from(progdata).join("guissh");
        }
    }
    #[cfg(target_os = "linux")]
    {
        // System daemon running as root uses /etc/guissh
        if unsafe { libc_geteuid() } == 0 {
            return PathBuf::from("/etc/guissh");
        }
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".guissh")
}

#[cfg(target_os = "linux")]
unsafe fn libc_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    geteuid()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssh_roundtrip_and_signature() {
        let kp = IdentityKeypair::generate();
        let openssh = kp.to_openssh_pub("test@host");
        let parsed = parse_openssh_ed25519(&openssh).expect("parse ssh-ed25519");
        assert_eq!(parsed, kp.verifying.to_bytes());

        let msg = b"guissh-challenge-nonce";
        let sig = kp.sign(msg);
        verify_ed25519_signature(&parsed, msg, &sig).expect("valid signature");
        assert!(verify_ed25519_signature(&parsed, b"tampered", &sig).is_err());
    }
}

