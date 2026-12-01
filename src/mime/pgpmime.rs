//! PGP/MIME message preparation and header rewriting (RFC 3156).
//!
//! This module transforms incoming PGP/MIME messages for list forwarding:
//! 1. Rewrites headers for list delivery (From, Reply-To, List-* fields)
//! 2. Rewraps the encrypted body with new subscriber PKESKs
//! 3. Assembles a valid multipart/encrypted structure with crypto-random boundary
//!
//! **RFC 3156 compliance**: The output is a valid PGP/MIME message with:
//! - multipart/encrypted Content-Type with protocol="application/pgp-encrypted"
//! - Version control part (application/pgp-encrypted)
//! - Encrypted data part (application/octet-stream with inline disposition)
//!
//! **Security**: MIME boundaries are generated from 16 bytes of cryptographic
//! randomness and validated to not appear in the message payload, preventing
//! boundary injection attacks.
use crate::{
    config::ListConfig,
    crypto::{keyring, rewrap},
    error::{MimeError, PolicyViolation},
};
use base64::Engine as _;
use mail_parser::{MessageParser, MimeHeaders, PartType};

pub fn process(raw: &[u8], list: &ListConfig) -> anyhow::Result<Vec<u8>> {
    Ok(prepare(raw, list)?.message)
}

/// A PGP/MIME message prepared for SMTP delivery.
///
/// Contains the complete RFC 5322 message (headers + body) and the envelope
/// recipient addresses extracted from the subscriber manifest. The message
/// is fully assembled and ready to pass to the SMTP transport.
///
/// **Invariants:**
/// - `message` is a valid RFC 5322 message with CRLF line endings
/// - `recipients` matches the subscriber list that was used for rewrapping
/// - Each recipient has a corresponding PKESK in the encrypted message body
pub struct PreparedMessage {
    pub message: Vec<u8>,
    pub recipients: Vec<lettre::Address>,
}

pub fn prepare(raw: &[u8], list: &ListConfig) -> anyhow::Result<PreparedMessage> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(MimeError::InvalidMultipartEncrypted)?;
    if header_end > crate::mime::headers::MAX_HEADER_SIZE {
        return Err(MimeError::InvalidHeaders("headers exceed size limit".into()).into());
    }
    let original_headers = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| MimeError::InvalidHeaders("headers must be UTF-8 or ASCII".into()))?;
    let mut out = crate::mime::headers::rewrite(original_headers, list)?;
    let message = MessageParser::default()
        .parse(raw)
        .ok_or(MimeError::InvalidMultipartEncrypted)?;
    let root = message
        .parts
        .first()
        .ok_or(MimeError::InvalidMultipartEncrypted)?;
    let valid = root.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("multipart")
            && ct
                .subtype()
                .is_some_and(|s| s.eq_ignore_ascii_case("encrypted"))
            && ct
                .attribute("protocol")
                .is_some_and(|s| s.eq_ignore_ascii_case("application/pgp-encrypted"))
    });
    if !valid {
        if list.reject_unencrypted {
            return Err(PolicyViolation::EncryptionRequired.into());
        }
        return Err(MimeError::InvalidMultipartEncrypted.into());
    }
    let children = match &root.body {
        PartType::Multipart(parts) => parts,
        _ => return Err(MimeError::InvalidMultipartEncrypted.into()),
    };
    if children.len() != 2 {
        return Err(MimeError::InvalidMultipartEncrypted.into());
    }
    let version = &message.parts[children[0]];
    if !version.content_type().is_some_and(|ct| {
        ct.ctype().eq_ignore_ascii_case("application")
            && ct
                .subtype()
                .is_some_and(|s| s.eq_ignore_ascii_case("pgp-encrypted"))
    }) {
        return Err(MimeError::InvalidMultipartEncrypted.into());
    }
    if version.is_encoding_problem || version.contents().trim_ascii() != b"Version: 1" {
        return Err(MimeError::InvalidMultipartEncrypted.into());
    }
    let payload = &message.parts[children[1]];
    if payload.is_encoding_problem
        || !payload.content_type().is_some_and(|ct| {
            ct.ctype().eq_ignore_ascii_case("application")
                && ct
                    .subtype()
                    .is_some_and(|s| s.eq_ignore_ascii_case("octet-stream"))
        })
    {
        return Err(MimeError::InvalidMultipartEncrypted.into());
    }
    let armored = match &payload.body {
        PartType::Text(text) => text.as_bytes(),
        PartType::Binary(bytes) | PartType::InlineBinary(bytes) => bytes.as_ref(),
        _ => return Err(MimeError::InvalidArmor.into()),
    };
    let secret = keyring::load_list(list)?;
    let subscribers = keyring::load_subscribers(&list.subscribers_dir, false)?;
    let rewritten = rewrap::rewrap_armored(armored, &secret, &subscribers.certs)
        .map_err(|e| anyhow::anyhow!(e))?;
    let boundary = random_boundary(&rewritten)?;
    out.push_str(&format!("\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: inline; filename=\"msg.asc\"\r\n\r\n"));
    out.push_str(std::str::from_utf8(&rewritten)?);
    out.push_str(&format!("\r\n--{boundary}--\r\n"));
    Ok(PreparedMessage {
        message: out.into_bytes(),
        recipients: subscribers.addresses,
    })
}

/// Generate a cryptographically random MIME boundary that doesn't collide
/// with the message content. Boundaries must be unique per RFC 2046 and not
/// appear in the MIME parts; this ensures both properties.
fn random_boundary(message: &[u8]) -> anyhow::Result<String> {
    const MAX_ATTEMPTS: usize = 10;
    for attempt in 0..MAX_ATTEMPTS {
        let mut bytes = [0u8; 16];
        getrandom::getrandom(&mut bytes)
            .map_err(|e| anyhow::anyhow!("random boundary generation failed: {e}"))?;
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&bytes);
        let candidate = format!("postcrypt-{}", encoded);
        // Check the boundary isn't already in the message (defensive, cheap).
        if !message.windows(candidate.len()).any(|w| w == candidate.as_bytes()) {
            return Ok(candidate);
        }
        tracing::warn!(attempt, "boundary collision detected, retrying");
    }
    anyhow::bail!("failed to generate unique boundary after {MAX_ATTEMPTS} attempts")
}
