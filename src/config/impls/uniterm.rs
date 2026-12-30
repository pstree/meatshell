//! uniTerm `.utm` connection export compatibility.
//!
//! An own-format export is a JSON document marked `format: "uniterm"`. When
//! `encrypted` is true, the password, passphrase and inline-key fields are
//! sealed with AES-256-GCM under a key derived with PBKDF2-HMAC-SHA256 from the
//! export password and the per-file salt in the `kdf` block:
//! `enc:v1:<base64(nonce)>:<base64(ciphertext+tag)>`.
//!
//! The export carries groups and connections; it does not include uniTerm's
//! separate `tunnels.json` store. For convenience the importer also reads a
//! `tunnels` array if present on the export, or the sibling/default uniTerm
//! `tunnels.json`, and attaches matching SSH port forwards to the sessions
//! they reference. Connection load balancing (`tunnelSSHConnId`) becomes a
//! MeatShell jump host.

use std::collections::{HashMap, HashSet};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use uuid::Uuid;

use super::structs::{AuthMethod, PortForward, Secret, Session, SessionKind};

type HmacSha256 = Hmac<Sha256>;

const UNITEM_FORMAT: &str = "uniterm";
const ENC_PREFIX: &str = "enc:v1:";
const AES_KEY_LEN: usize = 32;
const AES_NONCE_LEN: usize = 12;
const MAX_KDF_ITERATIONS: u32 = 2_000_000;

#[derive(Debug, Deserialize)]
struct UnitermFile {
    format: String,
    #[serde(default)]
    version: Option<u64>,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    kdf: Option<UnitermKdf>,
    #[serde(default)]
    groups: Vec<UnitermGroup>,
    #[serde(default)]
    connections: Vec<UnitermConnection>,
    /// Some exports (or a hand-combined backup) can carry port forwards here.
    #[serde(default)]
    tunnels: Vec<UnitermTunnel>,
}

#[derive(Debug, Deserialize)]
struct UnitermKdf {
    algo: String,
    iterations: u32,
    salt: String,
}

#[derive(Debug, Deserialize)]
struct UnitermGroup {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "parentId", default)]
    parent_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UnitermConnection {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    port: i64,
    #[serde(default)]
    user: String,
    #[serde(rename = "authType", default)]
    auth_type: String,
    #[serde(default)]
    password: String,
    #[serde(rename = "totpSecret", default)]
    totp_secret: String,
    #[serde(rename = "keyPath", default)]
    key_path: String,
    #[serde(rename = "keyContent", default)]
    key_content: String,
    #[serde(rename = "groupId", default)]
    group_id: Option<String>,
    #[serde(default)]
    remark: String,
    #[serde(rename = "tunnelSSHConnId", default)]
    tunnel_ssh_conn_id: String,
    #[serde(rename = "shellPath", default)]
    shell_path: String,
    #[serde(default)]
    cwd: String,
    #[serde(rename = "serialPort", default)]
    serial_port: String,
    #[serde(rename = "serialBaudRate", default)]
    serial_baud_rate: i64,
    #[serde(rename = "serialDataBits", default)]
    serial_data_bits: i64,
    #[serde(rename = "serialStopBits", default)]
    serial_stop_bits: Option<f64>,
    #[serde(rename = "serialParity", default)]
    serial_parity: String,
    #[serde(default)]
    encoding: String,
    #[serde(rename = "termType", default)]
    term_type: String,
    #[serde(rename = "x11Forwarding", default)]
    x11_forwarding: bool,
    #[serde(rename = "rdpFixedWidth", default)]
    rdp_width: i64,
    #[serde(rename = "rdpFixedHeight", default)]
    rdp_height: i64,
    #[serde(rename = "rdpDomain", default)]
    rdp_domain: String,
    #[serde(rename = "rdpAdminSession", default)]
    rdp_admin: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct UnitermTunnel {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    mode: String,
    #[serde(rename = "sshConnId", default)]
    ssh_conn_id: String,
    #[serde(rename = "listenHost", default)]
    listen_host: String,
    #[serde(rename = "listenPort", default)]
    listen_port: i64,
    #[serde(rename = "targetHost", default)]
    target_host: String,
    #[serde(rename = "targetPort", default)]
    target_port: i64,
    #[serde(rename = "autoStart", default)]
    auto_start: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UnitermTunnelFile {
    #[serde(default)]
    tunnels: Vec<UnitermTunnel>,
}

pub(super) struct ParsedExport {
    pub(super) sessions: Vec<Session>,
    pub(super) tunnels: Vec<UnitermTunnel>,
}

/// Whether this raw JSON is an encrypted uniTerm own-format export.
pub(super) fn needs_password(raw: &str) -> Result<bool> {
    let value: serde_json::Value = serde_json::from_str(raw).context("not valid JSON")?;
    if value.get("format").and_then(serde_json::Value::as_str) != Some(UNITEM_FORMAT) {
        return Ok(false);
    }
    Ok(value
        .get("encrypted")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false))
}

/// Parse a uniTerm `.utm` export. `password` is required when the file is
/// marked encrypted; secrets are decrypted in memory only.
pub(super) fn parse_export(raw: &str, password: Option<&str>) -> Result<ParsedExport> {
    let mut file: UnitermFile =
        serde_json::from_str(raw).context("invalid uniTerm export JSON")?;
    if file.format != UNITEM_FORMAT {
        bail!("not a uniTerm export");
    }
    if let Some(version) = file.version {
        if version != 1 {
            bail!("unsupported uniTerm export version {version}");
        }
    }

    let decrypt = if file.encrypted {
        let password = password.filter(|value| !value.is_empty()).context(
            "uniTerm export is password-protected; enter the export password",
        )?;
        let kdf = file.kdf.as_ref().context("uniTerm export is missing its kdf block")?;
        if kdf.algo != "pbkdf2-sha256" {
            bail!("unsupported uniTerm export kdf {:?}", kdf.algo);
        }
        if kdf.iterations == 0 || kdf.iterations > MAX_KDF_ITERATIONS {
            bail!("uniTerm export kdf iteration count is out of range");
        }
        let salt = STANDARD
            .decode(&kdf.salt)
            .context("uniTerm export kdf salt is not valid base64")?;
        let key = pbkdf2_hmac_sha256(password.as_bytes(), &salt, kdf.iterations, AES_KEY_LEN);
        Some(key)
    } else {
        None
    };

    for connection in &mut file.connections {
        if !connection.password.is_empty() {
            connection.password = decrypt_secret(&connection.password, decrypt.as_deref())?;
        }
        if !connection.totp_secret.is_empty() {
            connection.totp_secret = decrypt_secret(&connection.totp_secret, decrypt.as_deref())?;
        }
        if !connection.key_content.is_empty() {
            connection.key_content = decrypt_secret(&connection.key_content, decrypt.as_deref())?;
        }
    }

    let group_paths = build_group_paths(&file.groups);
    let source_ssh_ids: HashSet<String> = file
        .connections
        .iter()
        .filter(|connection| connection.kind == "ssh" && !connection.id.trim().is_empty())
        .map(|connection| connection.id.trim().to_string())
        .collect();

    let mut sessions = Vec::new();
    let mut jump_refs = Vec::new();
    for connection in file.connections {
        let source_id = connection.id.trim().to_string();
        let Some((session, jump_ref)) = connection.into_session(&group_paths)? else {
            continue;
        };
        if source_id.is_empty() {
            tracing::warn!("skipping uniTerm connection {:?}: empty id", session.name);
            continue;
        }
        sessions.push(session);
        jump_refs.push(jump_ref);
    }
    for (session, jump_ref) in sessions.iter_mut().zip(jump_refs) {
        if session.kind == SessionKind::Ssh
            && !jump_ref.is_empty()
            && source_ssh_ids.contains(jump_ref.as_str())
        {
            session.jump_session_id = jump_ref;
        }
    }

    Ok(ParsedExport {
        sessions,
        tunnels: file.tunnels,
    })
}

pub(super) fn parse_tunnels_file(raw: &str) -> Result<Vec<UnitermTunnel>> {
    let file: UnitermTunnelFile =
        serde_json::from_str(raw).context("invalid uniTerm tunnels JSON")?;
    Ok(file.tunnels)
}

/// Attach imported port forwards to the SSH sessions they reference. Forwards
/// whose exit connection was skipped/unmatched are ignored.
pub(super) fn attach_tunnels(sessions: &mut [Session], tunnels: Vec<UnitermTunnel>) {
    let index: HashMap<String, usize> = sessions
        .iter()
        .enumerate()
        .filter(|(_, session)| session.kind == SessionKind::Ssh)
        .map(|(index, session)| (session.id.clone(), index))
        .collect();
    for tunnel in tunnels {
        let Some(&session_index) = index.get(tunnel.ssh_conn_id.trim()) else {
            continue;
        };
        let Some(forward) = tunnel.into_forward() else {
            continue;
        };
        let session = &mut sessions[session_index];
        let duplicate = session.forwards.iter().any(|existing| {
            existing.kind == forward.kind
                && existing.bind_addr == forward.bind_addr
                && existing.bind_port == forward.bind_port
                && existing.host == forward.host
                && existing.host_port == forward.host_port
        });
        if !duplicate {
            session.forwards.push(forward);
        }
    }
}

impl UnitermTunnel {
    fn into_forward(self) -> Option<PortForward> {
        let kind = match self.mode.trim().to_ascii_lowercase().as_str() {
            "local" => "local",
            "remote" => "remote",
            "dynamic" => "dynamic",
            other => {
                tracing::warn!("skipping uniTerm tunnel {:?}: unsupported mode {other}", self.name);
                return None;
            }
        };
        let bind_port = u16::try_from(self.listen_port).ok().filter(|port| *port > 0)?;
        let bind_addr = match self.listen_host.trim() {
            "" => "127.0.0.1".to_string(),
            host => host.to_string(),
        };
        let (host, host_port) = if kind == "dynamic" {
            (String::new(), 0)
        } else {
            let port = u16::try_from(self.target_port).ok().filter(|port| *port > 0)?;
            let host = self.target_host.trim();
            if host.is_empty() {
                return None;
            }
            (host.to_string(), port)
        };
        Some(PortForward {
            id: if self.id.trim().is_empty() {
                Uuid::new_v4().to_string()
            } else {
                self.id.trim().to_string()
            },
            kind: kind.to_string(),
            auto_start: self.auto_start.unwrap_or(false),
            name: self.name.trim().to_string(),
            bind_addr,
            bind_port,
            host,
            host_port,
        })
    }
}

impl UnitermConnection {
    /// Returns `None` for connection types MeatShell has no equivalent for.
    fn into_session(
        self,
        group_paths: &HashMap<String, String>,
    ) -> Result<Option<(Session, String)>> {
        let source_kind = self.kind.trim().to_ascii_lowercase();
        let kind = match source_kind.as_str() {
            "ssh" => SessionKind::Ssh,
            "telnet" => SessionKind::Telnet,
            "rdp" => SessionKind::Rdp,
            "serial" => SessionKind::Serial,
            "local" | "wsl" => SessionKind::Local,
            other => {
                tracing::warn!(
                    "skipping uniTerm connection {:?}: unsupported type {other}",
                    self.name
                );
                return Ok(None);
            }
        };
        let group = self
            .group_id
            .as_deref()
            .and_then(|id| group_paths.get(id))
            .cloned()
            .unwrap_or_default();
        let mut session = Session::new_empty();
        session.id = self.id.trim().to_string();
        session.kind = kind;
        session.group = group;
        session.note = self.remark.trim().to_string();

        match kind {
            SessionKind::Ssh => {
                let host = self.host.trim().to_string();
                if host.is_empty() {
                    tracing::warn!("skipping uniTerm SSH connection {:?}: empty host", self.name);
                    return Ok(None);
                }
                let port = normalize_port(self.port, 22);
                let Some(port) = port else {
                    tracing::warn!("skipping uniTerm SSH connection {:?}: invalid port", self.name);
                    return Ok(None);
                };
                session.name = fallback_name(&self.name, &host);
                session.host = host;
                session.port = port;
                session.user = self.user.trim().to_string();
                session.password = Secret::new(self.password);
                session.private_key_path = self.key_path.trim().to_string();
                session.private_key_inline = Secret::new(self.key_content);
                session.auth = match self.auth_type.trim() {
                    "key" | "keyText" | "keytext" => AuthMethod::Key,
                    "agent" => AuthMethod::Agent,
                    "keyboard-interactive" => AuthMethod::KeyboardInteractive,
                    _ => AuthMethod::Password,
                };
                if session.auth == AuthMethod::Agent {
                    session.password = Secret::default();
                }
                session.x11_forwarding_enabled = self.x11_forwarding;
                apply_terminal_options(&mut session, &self.encoding, &self.term_type);
                let jump = if self.tunnel_ssh_conn_id.trim().is_empty() {
                    String::new()
                } else {
                    self.tunnel_ssh_conn_id.trim().to_string()
                };
                return Ok(Some((session, jump)));
            }
            SessionKind::Telnet => {
                let host = self.host.trim().to_string();
                if host.is_empty() {
                    tracing::warn!("skipping uniTerm Telnet connection {:?}: empty host", self.name);
                    return Ok(None);
                }
                let Some(port) = normalize_port(self.port, 23) else {
                    tracing::warn!("skipping uniTerm Telnet connection {:?}: invalid port", self.name);
                    return Ok(None);
                };
                session.name = fallback_name(&self.name, &host);
                session.host = host;
                session.port = port;
                session.user = self.user.trim().to_string();
                session.password = Secret::new(self.password);
                apply_terminal_options(&mut session, &self.encoding, &self.term_type);
            }
            SessionKind::Rdp => {
                let host = self.host.trim().to_string();
                if host.is_empty() {
                    tracing::warn!("skipping uniTerm RDP connection {:?}: empty host", self.name);
                    return Ok(None);
                }
                let Some(port) = normalize_port(self.port, 3389) else {
                    tracing::warn!("skipping uniTerm RDP connection {:?}: invalid port", self.name);
                    return Ok(None);
                };
                session.name = fallback_name(&self.name, &host);
                session.host = host;
                session.port = port;
                session.user = self.user.trim().to_string();
                session.password = Secret::new(self.password);
                session.rdp_domain = self.rdp_domain.trim().to_string();
                session.rdp_admin = self.rdp_admin;
                if self.rdp_width == -1 {
                    session.rdp_fullscreen = true;
                } else if self.rdp_width > 0 && self.rdp_height > 0 {
                    if let (Ok(width), Ok(height)) =
                        (u16::try_from(self.rdp_width), u16::try_from(self.rdp_height))
                    {
                        session.rdp_width = width;
                        session.rdp_height = height;
                    }
                }
            }
            SessionKind::Serial => {
                let device = if self.serial_port.trim().is_empty() {
                    self.host.trim().to_string()
                } else {
                    self.serial_port.trim().to_string()
                };
                if device.is_empty() {
                    tracing::warn!("skipping uniTerm serial connection {:?}: empty device", self.name);
                    return Ok(None);
                }
                session.name = fallback_name(&self.name, &device);
                session.serial_port = device;
                session.baud_rate = if self.serial_baud_rate > 0 {
                    self.serial_baud_rate as u32
                } else {
                    115_200
                };
                session.data_bits = match self.serial_data_bits {
                    5..=8 => self.serial_data_bits as u8,
                    _ => 8,
                };
                session.stop_bits = match self.serial_stop_bits.unwrap_or(1.0).round() as i64 {
                    1 => 1,
                    2 => 2,
                    _ => 1,
                };
                session.parity = match self.serial_parity.trim().to_ascii_lowercase().as_str() {
                    "odd" => "odd".to_string(),
                    "even" => "even".to_string(),
                    _ => "none".to_string(),
                };
            }
            SessionKind::Local => {
                let shell = self.shell_path.trim();
                let wsl_distro = shell
                    .strip_prefix("wsl://")
                    .or_else(|| (source_kind == "wsl").then_some(shell))
                    .map(str::trim)
                    .filter(|distro| !distro.is_empty());
                session.name = fallback_name(&self.name, "local");
                if let Some(distro) = wsl_distro {
                    session.host = "wsl".to_string();
                    session.local_distribution = distro.to_string();
                    session.local_program = String::new();
                } else {
                    let program = shell
                        .strip_prefix("admin://")
                        .or_else(|| shell.strip_prefix("clink://"))
                        .unwrap_or(shell)
                        .to_string();
                    session.host = if program.is_empty() {
                        "local".to_string()
                    } else {
                        program.clone()
                    };
                    session.local_program = program;
                }
                session.local_working_dir = self.cwd.trim().to_string();
                session.user = self.user.trim().to_string();
            }
        }
        Ok(Some((session, String::new())))
    }
}

fn fallback_name(name: &str, host: &str) -> String {
    match name.trim() {
        "" => host.to_string(),
        name => name.to_string(),
    }
}

fn normalize_port(raw: i64, default: u16) -> Option<u16> {
    if raw == 0 {
        Some(default)
    } else {
        u16::try_from(raw).ok().filter(|port| *port > 0)
    }
}

fn apply_terminal_options(session: &mut Session, encoding: &str, term_type: &str) {
    if !encoding.trim().is_empty() {
        session.encoding = encoding.trim().to_string();
    }
    if !term_type.trim().is_empty() {
        session.term_type = term_type.trim().to_string();
    }
}

fn build_group_paths(groups: &[UnitermGroup]) -> HashMap<String, String> {
    let by_id: HashMap<&str, &UnitermGroup> = groups
        .iter()
        .filter(|group| !group.id.trim().is_empty())
        .map(|group| (group.id.as_str(), group))
        .collect();
    let mut paths = HashMap::with_capacity(by_id.len());
    for id in by_id.keys() {
        let mut parts = Vec::new();
        let mut seen = HashSet::new();
        let mut current = *id;
        // Bound the walk so a malformed cycle in a hand-edited export cannot
        // hang the import.
        for _ in 0..64 {
            let Some(group) = by_id.get(current) else { break };
            if !seen.insert(current) {
                break;
            }
            let name = group.name.trim();
            if !name.is_empty() {
                parts.push(name.to_string());
            }
            match group.parent_id.as_deref().map(str::trim) {
                Some(parent) if !parent.is_empty() => current = parent,
                _ => break,
            }
        }
        parts.reverse();
        paths.insert((*id).to_string(), parts.join("/"));
    }
    paths
}

fn decrypt_secret(value: &str, key: Option<&[u8]>) -> Result<String> {
    if !value.starts_with(ENC_PREFIX) {
        if key.is_none() {
            // A plaintext secret is fine only for an unencrypted export.
            return Ok(value.to_string());
        }
        // Some fields may legitimately remain plaintext in an encrypted
        // export; keep them.
        return Ok(value.to_string());
    }
    if key.is_none() {
        bail!("uniTerm export contains encrypted secrets without a password");
    }
    decrypt_field(value, key.expect("checked above"))
        .context("failed to decrypt uniTerm export; check the export password")
}

fn decrypt_field(encoded: &str, key: &[u8]) -> Result<String> {
    let body = encoded.strip_prefix(ENC_PREFIX).context("missing enc:v1: prefix")?;
    let (nonce_b64, sealed_b64) = body.split_once(':').context("malformed encrypted field")?;
    let nonce_bytes = STANDARD.decode(nonce_b64).context("decode nonce")?;
    let sealed = STANDARD.decode(sealed_b64).context("decode ciphertext")?;
    if nonce_bytes.len() != AES_NONCE_LEN {
        bail!("invalid nonce length {}", nonce_bytes.len());
    }
    let cipher = Aes256Gcm::new_from_slice(key).context("invalid AES-256 key")?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plain = cipher.decrypt(nonce, sealed.as_slice()).context("GCM decrypt")?;
    String::from_utf8(plain).context("decrypted value is not UTF-8")
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, output_len: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(output_len);
    let mut block_index: u32 = 1;
    while output.len() < output_len {
        let mut mac = HmacSha256::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u: [u8; 32] = mac.finalize().into_bytes().into();
        let mut t = u;
        for _ in 1..iterations {
            let mut mac =
                HmacSha256::new_from_slice(password).expect("HMAC accepts any key length");
            mac.update(&u);
            u = mac.finalize().into_bytes().into();
            for (accumulated, byte) in t.iter_mut().zip(u.iter()) {
                *accumulated ^= *byte;
            }
        }
        output.extend_from_slice(&t);
        block_index = block_index.wrapping_add(1);
    }
    output.truncate(output_len);
    output
}

/// Test-only mirror of uniTerm's field cipher for building fixtures.
#[cfg(test)]
pub(super) fn encrypt_for_test(
    plaintext: &str,
    password: &str,
    salt: &[u8],
    iterations: u32,
) -> String {
    let key = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations, AES_KEY_LEN);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("test key length");
    let nonce_bytes = [7u8; AES_NONCE_LEN];
    let nonce = Nonce::from_slice(&nonce_bytes);
    let sealed = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .expect("test encryption");
    format!(
        "{}{}:{}:{}",
        ENC_PREFIX,
        STANDARD.encode(nonce_bytes),
        STANDARD.encode(sealed)
    )
}
