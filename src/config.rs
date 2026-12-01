use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize, Clone)]
pub struct Config {
    pub server: ServerConfig,
    pub smtp: SmtpConfig,
    pub lists: Vec<ListConfig>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct ServerConfig {
    pub lmtp_listen: String,
    pub lmtp_unix_socket: Option<PathBuf>,
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    #[serde(default = "default_connection_timeout")]
    pub connection_timeout_seconds: u64,
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    #[serde(default = "default_max_recipients")]
    pub max_recipients: usize,
}

#[derive(Debug, Deserialize, Clone)]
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

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        toml::from_str(&text).context("parsing TOML configuration")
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
        for list in &self.lists {
            validate_private_key_permissions(&list.private_key_path)?;
            if !list.subscribers_dir.is_dir() {
                bail!(
                    "subscriber directory does not exist: {}",
                    list.subscribers_dir.display()
                );
            }
            if list.address.trim().is_empty() || !list.address.contains('@') {
                bail!("invalid list address");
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
        if self.helo_name.as_ref().is_some_and(|name| {
            name.is_empty()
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
    let metadata =
        fs::metadata(path).with_context(|| format!("stat private key {}", path.display()))?;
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
