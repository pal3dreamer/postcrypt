use crate::{
    config::ListConfig,
    crypto::{keyring, rewrap},
    error::{MimeError, PolicyViolation},
};
use mail_parser::{MessageParser, MimeHeaders, PartType};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn process(raw: &[u8], list: &ListConfig) -> anyhow::Result<Vec<u8>> {
    Ok(prepare(raw, list)?.message)
}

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
    let boundary = format!(
        "postcrypt-{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    out.push_str(&format!("\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: inline; filename=\"msg.asc\"\r\n\r\n"));
    out.push_str(std::str::from_utf8(&rewritten)?);
    out.push_str(&format!("\r\n--{boundary}--\r\n"));
    Ok(PreparedMessage {
        message: out.into_bytes(),
        recipients: subscribers.addresses,
    })
}
