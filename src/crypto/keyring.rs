use anyhow::{Context, Result};
use sequoia_openpgp::{cert::Cert, parse::Parse, policy::StandardPolicy, packet::Packet};
use std::{fs, path::Path};

pub fn load_cert(path: &Path) -> Result<Cert> {
    let bytes = fs::read(path).with_context(|| format!("reading OpenPGP certificate {}", path.display()))?;
    Cert::from_bytes(&bytes).context("parsing OpenPGP certificate")
}

pub fn load_secret_key(path: &Path, passphrase: Option<&str>) -> Result<Cert> {
    let cert = load_cert(path)?;
    let Some(passphrase) = passphrase else { return Ok(cert); };
    let password = sequoia_openpgp::crypto::Password::from(passphrase);
    let packets: Vec<_> = cert.into_tsk().into_packets().map(|packet| -> Result<Packet> {
        Ok(match packet {
            Packet::SecretKey(key) => Packet::SecretKey(key.decrypt_secret(&password)?),
            Packet::SecretSubkey(key) => Packet::SecretSubkey(key.decrypt_secret(&password)?),
            packet => packet,
        })
    }).collect::<Result<Vec<_>>>()?;
    Cert::from_packets(packets.into_iter()).context("rebuilding decrypted secret certificate")
}

pub fn subscriber_addresses(cert: &Cert) -> Vec<String> {
    cert.userids().filter_map(|userid| {
        let text = userid.userid().to_string();
        let start = text.rfind('<')?;
        let end = text[start + 1..].find('>')? + start + 1;
        Some(text[start + 1..end].to_string())
    }).collect()
}

pub fn valid_subscriber_certs(dir: &Path, policy: &StandardPolicy) -> Result<Vec<Cert>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading subscriber directory {}", dir.display()))? {
        let entry = entry?;
        if !entry.file_type()?.is_file() { continue; }
        match load_cert(&entry.path()) {
            Ok(cert) => {
                if cert.keys().with_policy(policy, None).supported().alive().revoked(false).for_transport_encryption().next().is_some() {
                    result.push(cert);
                } else {
                    tracing::warn!(path = %entry.path().display(), "subscriber has no valid encryption subkey");
                }
            }
            Err(error) => tracing::warn!(path = %entry.path().display(), %error, "skipping invalid subscriber certificate"),
        }
    }
    Ok(result)
}
