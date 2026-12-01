//! Configuration loading, validation, and security policy enforcement.
//!
//! This module defines the TOML configuration schema and validates all security-
//! sensitive properties before the server starts:
//! - Private key file permissions must be 0o600 (owner-only read/write)
//! - Display names are length-limited and cannot contain quote/backslash characters
//! - List addresses must be unique across all configured lists
//! - SMTP credentials are validated if authentication is configured
//!
//! Configuration is loaded once at startup via [`Config::load()`] and must be
//! validated with [`Config::validate()`] before use. Validation failures are
//! fail-fast: the server refuses to start rather than operating with weak security.
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub smtp: SmtpConfig,
    pub lists: Vec<ListConfig>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub lmtp_listen: String,
    pub lmtp_unix_socket: Option<PathBuf>,
    /// Unix user IDs allowed to connect to the Unix-socket listener.
    /// Defaults to only the process's own effective UID. TCP connections are
    /// unaffected.
    pub lmtp_unix_allowed_uids: Option<Vec<u32>>,
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    #[serde(default = "default_connection_timeout")]
    pub connection_timeout_seconds: u64,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_max_recipients")]
    pub max_recipients: usize,
    /// Maximum number of new connections accepted per second across all
    /// listeners. Connections beyond this rate are dropped immediately.
    #[serde(default = "default_max_connections_per_second")]
    pub max_connections_per_second: usize,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub starttls: bool,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub helo_name: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct ListConfig {
    pub address: String,
    pub display_name: String,
    pub list_id: String,
    pub private_key_path: PathBuf,
    pub passphrase_env: Option<String>,
    pub subscribers_dir: PathBuf,
    #[serde(default)]
    pub reject_unencrypted: bool,
}

fn default_max_message_size() -> usize {
    25 * 1024 * 1024
}
fn default_connection_timeout() -> u64 {
    60
}
fn default_max_connections() -> usize {
    32
}
fn default_max_recipients() -> usize {
    100
}
fn default_max_connections_per_second() -> usize {
    50
}

/// Maximum length of a list display name.
const MAX_DISPLAY_NAME_LEN: usize = 100;
/// Maximum length of a List-Id value (RFC 2919 grammar is looser, but this
/// matches common MTA expectations).
const MAX_LIST_ID_LEN: usize = 255;
/// Maximum length of an SMTP HELO name.
const MAX_HELO_LEN: usize = 255;

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        toml::from_str(&text).with_context(|| {
            format!(
                "parsing TOML configuration from {}\n\
                 Common issues:\n\
                 - Check field names (e.g., 'passphrase_env', not 'passphrase')\n\
                 - Verify [[lists]] uses double brackets for array of tables\n\
                 - Ensure string values are quoted\n\
                 - Check for typos in section names [server], [smtp], [[lists]]",
                path.display()
            )
        })
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.max_message_size == 0
            || self.server.connection_timeout_seconds == 0
            || self.server.max_connections == 0
            || self.server.max_recipients == 0
        {
            bail!("server limits must be positive");
        }
        self.smtp.validate()?;
        if self.lists.is_empty() {
            bail!("at least one list is required");
        }
        self.server
            .lmtp_listen
            .parse::<std::net::SocketAddr>()
            .context("invalid LMTP socket address")?;
        let mut seen = std::collections::HashSet::new();
        for list in &self.lists {
            validate_private_key_permissions(&list.private_key_path)?;
            if !list.subscribers_dir.is_dir() {
                bail!(
                    "subscriber directory does not exist: {}",
                    list.subscribers_dir.display()
                );
            }
            list.address
                .parse::<lettre::Address>()
                .context("invalid list address")?;
            if !seen.insert(list.address.to_ascii_lowercase()) {
                bail!("duplicate list address");
            }
            if list.display_name.is_empty()
                || list.display_name.len() > MAX_DISPLAY_NAME_LEN
                || list.display_name.chars().any(|c| c.is_control() || c == '"' || c == '\\')
            {
                bail!("invalid list display name");
            }
            if list.list_id.is_empty()
                || list.list_id.len() > MAX_LIST_ID_LEN
                || !list
                    .list_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            {
                bail!("invalid List-Id");
            }
            crate::crypto::keyring::load_list(list)?;
            let snapshot = crate::crypto::keyring::load_subscribers(&list.subscribers_dir, true)?;
            for recipient in snapshot.addresses {
                if self.list(recipient.as_ref()).is_some() {
                    bail!("subscriber points to a configured list, causing a forwarding loop");
                }
            }
        }
        Ok(())
    }

    pub fn list(&self, address: &str) -> Option<&ListConfig> {
        self.lists
            .iter()
            .find(|l| l.address.eq_ignore_ascii_case(address))
    }
}

impl SmtpConfig {
    pub fn validate(&self) -> Result<()> {
        if self.username.is_some() != self.password_env.is_some() {
            bail!("SMTP username and password_env must be configured together");
        }
        if self.username.is_some() && !self.starttls {
            bail!("SMTP authentication requires starttls=true");
        }
        if self.host.is_empty() || self.port == 0 {
            bail!("SMTP host and port must be valid");
        }
        if self
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        {
            bail!("invalid SMTP host");
        }
        if let Some(variable) = &self.password_env {
            let value = zeroize::Zeroizing::new(
                std::env::var(variable).context("SMTP password environment variable is missing")?,
            );
            if value.is_empty() {
                bail!("empty SMTP password");
            }
        }
        if self.helo_name.as_ref().is_some_and(|name| {
            name.is_empty()
                || name.len() > MAX_HELO_LEN
                || !name.is_ascii()
                || name
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        }) {
            bail!("invalid SMTP HELO name");
        }
        Ok(())
    }
}

pub fn validate_private_key_permissions(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("stat private key {}", path.display()))?;
    if !metadata.is_file() {
        bail!("private key is not a regular file");
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "private key must not be group- or world-accessible: {}",
            path.display()
        );
    }
    if mode != 0o600 {
        tracing::warn!(path = %path.display(), mode = format_args!("{:o}", mode), "private key permissions are not 0600");
    }
    Ok(())
}
