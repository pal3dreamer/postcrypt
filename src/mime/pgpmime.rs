use crate::{config::ListConfig, crypto::{keyring, rewrap}, error::{MimeError, PolicyViolation}};
use mail_parser::{MessageParser, PartType};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn process(raw: &[u8], list: &ListConfig) -> anyhow::Result<Vec<u8>> {
    let message = MessageParser::default().parse(raw).ok_or(MimeError::InvalidMultipartEncrypted)?;
    let root = message.parts.first().ok_or(MimeError::InvalidMultipartEncrypted)?;
    let content_type = message.header_raw("content-type").unwrap_or_default().to_ascii_lowercase();
    if !content_type.contains("multipart/encrypted") || !content_type.contains("application/pgp-encrypted") {
        if list.reject_unencrypted { return Err(PolicyViolation::EncryptionRequired.into()); }
        return Err(MimeError::InvalidMultipartEncrypted.into());
    }
    let children = match &root.body { PartType::Multipart(parts) => parts, _ => return Err(MimeError::InvalidMultipartEncrypted.into()) };
    if children.len() != 2 { return Err(MimeError::InvalidMultipartEncrypted.into()); }
    let version = &message.parts[children[0]];
    let version_text = match &version.body { PartType::Text(text) => text.as_ref(), _ => "" };
    if !version_text.to_ascii_lowercase().contains("version: 1") { return Err(MimeError::InvalidMultipartEncrypted.into()); }
    let payload = &message.parts[children[1]];
    let armored = match &payload.body { PartType::Text(text) => text.as_bytes(), PartType::Binary(bytes) | PartType::InlineBinary(bytes) => bytes.as_ref(), _ => return Err(MimeError::InvalidArmor.into()) };
    let passphrase = list.passphrase_env.as_ref().map(std::env::var).transpose()?;
    let secret = keyring::load_secret_key(&list.private_key_path, passphrase.as_deref())?;
    let subscribers = keyring::valid_subscriber_certs(&list.subscribers_dir, &sequoia_openpgp::policy::StandardPolicy::new())?;
    let rewritten = rewrap::rewrap_armored(armored, &secret, &subscribers).map_err(|e| anyhow::anyhow!(e))?;
    let boundary = format!("postcrypt-{}", SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos());
    let header_end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or(MimeError::InvalidMultipartEncrypted)?;
    let original_headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut out = crate::mime::headers::rewrite(&original_headers, list);
    out.push_str(&format!("\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Disposition: inline; filename=\"msg.asc\"\r\n\r\n"));
    out.push_str(std::str::from_utf8(&rewritten)?);
    out.push_str(&format!("\r\n--{boundary}--\r\n"));
    Ok(out.into_bytes())
}
