//! Subscriber keyring management and certificate validation.
//!
//! This module loads OpenPGP certificates from the subscriber manifest and enforces
//! defense-in-depth security policies:
//! - Fingerprint pinning: each subscriber's certificate fingerprint must match the
//!   pinned value in `subscribers.toml`, preventing certificate substitution attacks
//! - TOCTOU protection: certificates are opened and fstat'd atomically to prevent
//!   symlink swaps between directory scan and actual read
//! - Algorithm allowlist: only RSAEncryptSign, ECDH, and EdDSA keys are accepted
//! - Policy enforcement: expired, revoked, or policy-violating certificates are
//!   rejected (strict mode) or skipped with warnings (normal mode)
//!
//! The subscriber manifest (`subscribers.toml`) is the authoritative source for
//! delivery destinations. Certificate User IDs are never used as addresses.
use anyhow::{Context, Result};
use sequoia_openpgp::{
    cert::Cert,
    packet::Packet,
    parse::Parse,
    policy::StandardPolicy,
    types::PublicKeyAlgorithm,
};
use std::{fs, io::Read, path::Path};

/// Allowlist of public-key algorithms accepted for subscriber and list keys.
/// This is defense-in-depth: Sequoia's StandardPolicy already rejects obsolete
/// algorithms, but an explicit check surfaces them as a clear error rather than
/// a policy rejection.
fn is_acceptable_pk_algorithm(algo: PublicKeyAlgorithm) -> bool {
    matches!(
        algo,
        PublicKeyAlgorithm::RSAEncryptSign
            | PublicKeyAlgorithm::ECDH
            | PublicKeyAlgorithm::EdDSA
    )
}

/// Short, non-identifying form of a fingerprint for logs: last 8 hex digits.
fn short_fingerprint(fp: &sequoia_openpgp::Fingerprint) -> String {
    let hex = fp.to_hex();
    let start = hex.len().saturating_sub(8);
    format!("…{}", &hex[start..])
}

pub fn load_cert(path: &Path) -> Result<Cert> {
    let bytes = read_regular_file(path)
        .with_context(|| format!("reading OpenPGP certificate {}", path.display()))?;
    Cert::from_bytes(&bytes).context("parsing OpenPGP certificate")
}

/// Open `path`, verify via fstat that it is a regular file (not a symlink or
/// device that was swapped in after the directory-entry check), then read it.
/// This closes the TOCTOU window between symlink_metadata and the actual read.
fn read_regular_file(path: &Path) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file.metadata()
        .with_context(|| format!("fstat {}", path.display()))?;
    if !meta.file_type().is_file() {
        anyhow::bail!("not a regular file: {}", path.display());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok(bytes)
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
        // Use read_regular_file to open and fstat atomically, closing the TOCTOU
        // window between a directory-entry check and the actual read.
        let cert = {
            let bytes = read_regular_file(&path)
                .with_context(|| format!("reading subscriber certificate {}", path.display()))?;
            Cert::from_bytes(&bytes).context("parsing subscriber certificate")?
        };
        if cert.fingerprint() != expected {
            anyhow::bail!("subscriber certificate fingerprint mismatch");
        }
        // Verify every encryption-capable key uses an acceptable algorithm.
        let policy_check = certificate_usable(&cert, &policy)
            && cert
                .keys()
                .with_policy(&policy, None)
                .supported()
                .alive()
                .revoked(false)
                .for_transport_encryption()
                .next()
                .is_some();
        let algo_check = cert
            .keys()
            .any(|k| !is_acceptable_pk_algorithm(k.key().pk_algo()));
        if algo_check {
            if strict {
                anyhow::bail!(
                    "subscriber {} uses an unacceptable public-key algorithm",
                    short_fingerprint(&cert.fingerprint())
                );
            }
            tracing::warn!(
                fingerprint = %short_fingerprint(&cert.fingerprint()),
                "skipping subscriber with unacceptable public-key algorithm"
            );
            continue;
        }
        if !policy_check {
            if strict {
                anyhow::bail!(
                    "subscriber {} has no valid encryption key",
                    short_fingerprint(&cert.fingerprint())
                );
            }
            tracing::warn!(
                fingerprint = %short_fingerprint(&cert.fingerprint()),
                "skipping subscriber with no usable encryption key"
            );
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
    // Verify the list key's algorithm is in the acceptable set.
    if cert
        .keys()
        .any(|k| !is_acceptable_pk_algorithm(k.key().pk_algo()))
    {
        anyhow::bail!("list certificate uses an unacceptable public-key algorithm");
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
