use anyhow::{Context, Result};
use sequoia_openpgp::{cert::Cert, packet::Packet, parse::Parse, policy::StandardPolicy};
use std::{fs, path::Path};

pub fn load_cert(path: &Path) -> Result<Cert> {
    let bytes = fs::read(path)
        .with_context(|| format!("reading OpenPGP certificate {}", path.display()))?;
    Cert::from_bytes(&bytes).context("parsing OpenPGP certificate")
}

pub fn certificate_usable(cert: &Cert, policy: &StandardPolicy) -> bool {
    cert.with_policy(policy, None).is_ok_and(|valid| {
        valid.alive().is_ok()
            && matches!(
                valid.revocation_status(),
                sequoia_openpgp::types::RevocationStatus::NotAsFarAsWeKnow
            )
    })
}

pub fn load_secret_key(path: &Path, passphrase: Option<&str>) -> Result<Cert> {
    let cert = load_cert(path)?;
    let Some(passphrase) = passphrase else {
        return Ok(cert);
    };
    let password = sequoia_openpgp::crypto::Password::from(passphrase);
    let packets: Vec<_> = cert
        .into_tsk()
        .into_packets()
        .map(|packet| -> Result<Packet> {
            Ok(match packet {
                Packet::SecretKey(key) => Packet::SecretKey(if key.has_unencrypted_secret() {
                    key
                } else {
                    key.decrypt_secret(&password)?
                }),
                Packet::SecretSubkey(key) => {
                    Packet::SecretSubkey(if key.has_unencrypted_secret() {
                        key
                    } else {
                        key.decrypt_secret(&password)?
                    })
                }
                packet => packet,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Cert::from_packets(packets.into_iter()).context("rebuilding decrypted secret certificate")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    subscribers: Vec<Subscriber>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Subscriber {
    address: String,
    certificate: std::path::PathBuf,
    fingerprint: String,
}

pub struct SubscriberSnapshot {
    pub certs: Vec<Cert>,
    pub addresses: Vec<lettre::Address>,
}

/// The manifest is the administrator's explicit authorization, not a certificate UID.
pub fn load_subscribers(dir: &Path, strict: bool) -> Result<SubscriberSnapshot> {
    let manifest: Manifest = toml::from_str(&fs::read_to_string(dir.join("subscribers.toml"))?)
        .context("parsing subscriber manifest")?;
    let mut snapshot = SubscriberSnapshot {
        certs: Vec::new(),
        addresses: Vec::new(),
    };
    let mut addresses = std::collections::HashSet::new();
    let policy = StandardPolicy::new();
    for subscriber in manifest.subscribers {
        let address: lettre::Address = subscriber
            .address
            .parse()
            .context("invalid subscriber address")?;
        if !addresses.insert(subscriber.address.to_ascii_lowercase()) {
            anyhow::bail!("duplicate subscriber address");
        }
        if subscriber.certificate.components().count() != 1
            || !matches!(
                subscriber.certificate.components().next(),
                Some(std::path::Component::Normal(_))
            )
        {
            anyhow::bail!("subscriber certificate must be a filename within subscribers_dir");
        }
        let expected: sequoia_openpgp::Fingerprint = subscriber
            .fingerprint
            .parse()
            .context("invalid pinned fingerprint")?;
        let path = dir.join(&subscriber.certificate);
        if !fs::symlink_metadata(&path)?.file_type().is_file() {
            anyhow::bail!("subscriber certificate must be a regular file, not a symlink");
        }
        let cert = load_cert(&path)?;
        if cert.fingerprint() != expected {
            anyhow::bail!("subscriber certificate fingerprint mismatch");
        }
        let valid = certificate_usable(&cert, &policy)
            && cert
                .keys()
                .with_policy(&policy, None)
                .supported()
                .alive()
                .revoked(false)
                .for_transport_encryption()
                .next()
                .is_some();
        if !valid {
            if strict {
                anyhow::bail!(
                    "subscriber {} has no valid encryption key",
                    cert.fingerprint()
                );
            }
            tracing::warn!(fingerprint = %cert.fingerprint(), "skipping subscriber with no usable encryption key");
            continue;
        }
        snapshot.certs.push(cert);
        snapshot.addresses.push(address);
    }
    if snapshot.certs.is_empty() {
        anyhow::bail!("no valid subscribers");
    }
    Ok(snapshot)
}

pub fn load_list(list: &crate::config::ListConfig) -> Result<Cert> {
    crate::config::validate_private_key_permissions(&list.private_key_path)?;
    let passphrase = list
        .passphrase_env
        .as_ref()
        .map(|name| std::env::var(name).map(zeroize::Zeroizing::new))
        .transpose()
        .context("list passphrase environment variable is missing")?;
    let cert = load_secret_key(
        &list.private_key_path,
        passphrase.as_ref().map(|p| p.as_str()),
    )?;
    let policy = StandardPolicy::new();
    if !certificate_usable(&cert, &policy) {
        anyhow::bail!("list certificate is expired, revoked, or invalid");
    }
    let key = cert
        .keys()
        .unencrypted_secret()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
        .next()
        .context("list has no unlocked, valid encryption secret key")?;
    key.key()
        .clone()
        .into_keypair()
        .context("list encryption key cannot be used")?;
    Ok(cert)
}
