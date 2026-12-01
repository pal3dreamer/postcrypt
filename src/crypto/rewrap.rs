//! SEIPD packet rewrapping without body decryption (zero-plaintext exposure).
//!
//! This module implements the core cryptographic operation: replacing PKESKs
//! (session key packets) in an OpenPGP message without touching the encrypted
//! message body. The encrypted data remains opaque wire bytes throughout.
//!
//! **Security guarantee**: The plaintext message body is NEVER decrypted or
//! held in memory. Only the session key (which decrypts the body) is briefly
//! recovered, used to generate new PKESKs for subscribers, then immediately
//! dropped from memory.
//!
//! **Validation**: The framing parser enforces strict limits on packet structure
//! to prevent DoS attacks via crafted length fields, excessive partial chunks,
//! or integer overflow on 32-bit platforms (all arithmetic uses u64 internally).
//!
//! **Compatibility**: Supports only SEIPD v1 (tag 18) with AES-128/192/256.
//! Rejects unsupported algorithms, malformed packets, and non-message structures.
use crate::error::CryptoError;
use pgp::{
    parse::{PacketParser, PacketParserResult, Parse},
    policy::StandardPolicy,
    serialize::{
        stream::{Armorer, Message},
        Marshal,
    },
    types::SymmetricAlgorithm,
    Cert, Packet,
};
use sequoia_openpgp as pgp;
use std::io::{Read, Write};

const MAX_PKESKS: usize = 1024;
/// Bounds the number of partial-body chunks a single packet may use, so many
/// tiny chunks cannot force excessive parser iteration.
const MAX_PARTIAL_CHUNKS: usize = 1000;
/// Cap on the dearmored binary form. Armored input is already bounded by the
/// transport's message-size limit, but this provides defense-in-depth.
const MAX_BINARY_SIZE: usize = 64 * 1024 * 1024;
/// Minimum size for valid partial-body SEIPD chunks per OpenPGP spec.
const MIN_PARTIAL_CHUNK_SIZE: u64 = 512;

/// Short, non-identifying form of a fingerprint for logs: last 8 hex digits.
fn short_fingerprint(fp: &pgp::Fingerprint) -> String {
    let hex = fp.to_hex();
    let start = hex.len().saturating_sub(8);
    format!("…{}", &hex[start..])
}

pub fn rewrap_armored(
    input: &[u8],
    list: &Cert,
    subscribers: &[Cert],
) -> Result<Vec<u8>, CryptoError> {
    if !input.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        return Err(CryptoError::UnsupportedPacketStructure);
    }
    // Phase 1: dearmor with a hard size cap (no decompression; cap is defensive).
    let mut binary = Vec::new();
    {
        let mut reader = pgp::armor::Reader::from_bytes(
            input,
            pgp::armor::ReaderMode::Tolerant(Some(pgp::armor::Kind::Message)),
        );
        // read_to_end on a Take will stop at the cap. If there is any remaining
        // input, the message is too large.
        let n = reader
            .by_ref()
            .take(MAX_BINARY_SIZE as u64)
            .read_to_end(&mut binary)
            .map_err(parse_error)?;
        if n == MAX_BINARY_SIZE {
            // Try to read one more byte; success means the input exceeded the cap.
            let mut extra = [0u8; 1];
            if reader.read(&mut extra).map_err(parse_error)? > 0 {
                return Err(CryptoError::UnsupportedPacketStructure);
            }
        }
    }
    let frames = frames(&binary)?;
    let (payload, recipients) = frames
        .split_last()
        .ok_or(CryptoError::UnsupportedPacketStructure)?;
    if payload.tag != 18
        || payload.version != Some(1)
        || recipients.is_empty()
        || recipients.len() > MAX_PKESKS
        || recipients
            .iter()
            .any(|f| f.tag != 1 || f.version != Some(3))
    {
        return Err(CryptoError::UnsupportedPacketStructure);
    }
    let mut pkesks = Vec::new();
    for frame in recipients {
        let parser = PacketParser::from_bytes(frame.raw).map_err(parse_error)?;
        let PacketParserResult::Some(parser) = parser else {
            return Err(CryptoError::UnsupportedPacketStructure);
        };
        let (Packet::PKESK(pkesk), _) = parser.next().map_err(parse_error)? else {
            return Err(CryptoError::UnsupportedPacketStructure);
        };
        pkesks.push(pkesk);
    }
    let policy = StandardPolicy::new();
    if !crate::crypto::keyring::certificate_usable(list, &policy) {
        return Err(CryptoError::KeyPolicy(
            "list certificate is expired, revoked, or invalid".into(),
        ));
    }
    // Phase 2: validate subscriber certificates BEFORE recovering the session
    // key so the key is live only during the compact PKESK-serialization loop.
    let mut usable: Vec<&Cert> = Vec::new();
    for cert in subscribers {
        if !crate::crypto::keyring::certificate_usable(cert, &policy) {
            tracing::warn!(
                fingerprint = %short_fingerprint(&cert.fingerprint()),
                "skipping expired, revoked, or invalid subscriber certificate"
            );
            continue;
        }
        let has_enc_key = cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
            .next()
            .is_some();
        if has_enc_key {
            usable.push(cert);
        } else {
            tracing::warn!(
                fingerprint = %short_fingerprint(&cert.fingerprint()),
                "subscriber has no valid encryption key"
            );
        }
    }
    if usable.is_empty() {
        return Err(CryptoError::NoValidSubscribers);
    }
    // Phase 3: recover the session key.
    let mut recovered = None;
    'keys: for key in list
        .keys()
        .unencrypted_secret()
        .with_policy(&policy, None)
        .supported()
        .alive()
        .revoked(false)
        .for_transport_encryption()
    {
        let mut pair = key
            .key()
            .clone()
            .into_keypair()
            .map_err(|e| CryptoError::KeyPolicy(e.to_string()))?;
        for pkesk in &pkesks {
            if let Some(value) = pkesk.decrypt(&mut pair, None) {
                recovered = Some(value);
                break 'keys;
            }
        }
    }
    // Sequoia's SessionKey owns protected memory and clears it on drop.
    let (algorithm, session_key) = recovered.ok_or(CryptoError::NoMatchingListKey)?;
    let algorithm = algorithm.ok_or(CryptoError::UnsupportedPacketStructure)?;
    if !matches!(
        algorithm,
        SymmetricAlgorithm::AES128 | SymmetricAlgorithm::AES192 | SymmetricAlgorithm::AES256
    ) {
        return Err(CryptoError::UnsupportedPacketStructure);
    }
    // Phase 4: session key is live only for this tight serialization loop.
    // Pre-allocate capacity to avoid reallocations (typical PKESK is ~100-150 bytes).
    let mut new_packets = Vec::with_capacity(usable.len() * 150);
    let mut seen = std::collections::HashSet::with_capacity(usable.len());
    for cert in &usable {
        for key in cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
        {
            if !seen.insert(key.key().fingerprint()) {
                continue;
            }
            let packet =
                pgp::packet::pkesk::PKESK3::for_recipient(algorithm, &session_key, key.key())
                    .map_err(|e| CryptoError::Serialize(e.to_string()))?;
            Packet::from(packet)
                .serialize(&mut new_packets)
                .map_err(|e| CryptoError::Serialize(e.to_string()))?;
        }
    }
    drop(session_key);
    let mut output = Vec::new();
    {
        let mut armor = Armorer::new(Message::new(&mut output))
            .build()
            .map_err(parse_error)?;
        armor.write_all(&new_packets).map_err(parse_error)?;
        armor.write_all(payload.raw).map_err(parse_error)?;
        armor.finalize().map_err(parse_error)?;
    }
    Ok(output)
}

fn parse_error(error: impl std::fmt::Display) -> CryptoError {
    CryptoError::Parse(error.to_string())
}

struct Frame<'a> {
    tag: u8,
    version: Option<u8>,
    raw: &'a [u8],
}

// Framing only: never interprets any encrypted packet body beyond its version.
// All length arithmetic is done in u64 and converted to usize via checked casts
// so crafted length fields cannot overflow on any pointer-width platform.
fn frames(input: &[u8]) -> Result<Vec<Frame<'_>>, CryptoError> {
    let mut result = Vec::new();
    let mut offset = 0usize;
    while offset < input.len() {
        if result.len() > MAX_PKESKS {
            return Err(CryptoError::UnsupportedPacketStructure);
        }
        let start = offset;
        let header = input[offset];
        offset += 1;
        if header & 0x80 == 0 {
            return Err(parse_error("invalid packet header"));
        }
        let tag = if header & 0x40 != 0 {
            header & 0x3f
        } else {
            (header >> 2) & 15
        };
        let mut version = None;
        if header & 0x40 != 0 {
            let mut chunks = 0usize;
            loop {
                chunks += 1;
                if chunks > MAX_PARTIAL_CHUNKS {
                    return Err(CryptoError::UnsupportedPacketStructure);
                }
                let first = take(input, &mut offset, 1)?[0];
                let (len_u64, partial) = match first {
                    0..=191 => (u64::from(first), false),
                    192..=223 => (
                        (u64::from(first) - 192) * 256
                            + u64::from(take(input, &mut offset, 1)?[0])
                            + 192,
                        false,
                    ),
                    224..=254 => (1u64 << (first & 31), true),
                    255 => {
                        let b = take(input, &mut offset, 4)?;
                        (u64::from(u32::from_be_bytes(b.try_into().unwrap())), false)
                    }
                };
                if partial && (tag != 18 || (offset == start + 2 && len_u64 < MIN_PARTIAL_CHUNK_SIZE)) {
                    return Err(CryptoError::UnsupportedPacketStructure);
                }
                let len = usize::try_from(len_u64)
                    .map_err(|_| parse_error("packet length exceeds addressable size"))?;
                let body = take(input, &mut offset, len)?;
                if version.is_none() {
                    version = body.first().copied();
                }
                if !partial {
                    break;
                }
            }
        } else {
            let width = match header & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                _ => return Err(CryptoError::UnsupportedPacketStructure),
            };
            let len_u64 = take(input, &mut offset, width)?
                .iter()
                .fold(0u64, |n, b| (n << 8) | u64::from(*b));
            let len = usize::try_from(len_u64)
                .map_err(|_| parse_error("packet length exceeds addressable size"))?;
            version = take(input, &mut offset, len)?.first().copied();
        }
        result.push(Frame {
            tag,
            version,
            raw: &input[start..offset],
        });
    }
    Ok(result)
}

fn take<'a>(input: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8], CryptoError> {
    let end = offset
        .checked_add(len)
        .ok_or_else(|| parse_error("packet length overflow"))?;
    let bytes = input
        .get(*offset..end)
        .ok_or_else(|| parse_error("truncated packet"))?;
    *offset = end;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn distinguishes_old_and_new_headers() {
        for header in [0xc1, 0x84] {
            let data = [header, 1, 3];
            let f = frames(&data).unwrap();
            assert_eq!(f[0].tag, 1);
            assert_eq!(f[0].raw, data);
        }
    }
    #[test]
    fn parses_partial_chunks_without_changing_wire_bytes() {
        let mut data = vec![0xd2, 233];
        data.extend([1; 512]);
        data.extend([2, 42, 43]);
        let f = frames(&data).unwrap();
        assert_eq!(f[0].raw, data);
        data.pop();
        assert!(frames(&data).is_err());
    }
    #[test]
    fn rejects_truncated_lengths_and_bodies() {
        for data in [&[0xc1][..], &[0xc1, 255, 0][..], &[0xc1, 4, 1][..], &[0xd2, 233, 1][..]] {
            assert!(frames(data).is_err());
        }
    }
    #[test]
    fn examines_trailing_packets() {
        assert_eq!(frames(&[0xd2, 1, 1, 0xcb, 1, 0]).unwrap().len(), 2);
        assert!(frames(&[0xd2, 1, 1, 0]).is_err());
    }
    #[test]
    fn rejects_excessive_partial_chunk_counts() {
        // Build a SEIPD with `partials` 512-byte partial-body chunks followed
        // by a final 2-byte body. Each chunk is one loop iteration; the final
        // body is one more. So total iterations = partials + 1.
        let build = |partials: usize| {
            // Header: new-format tag=18 (0xC0|18 = 0xD2), first length byte.
            let mut data = vec![0xd2, 233]; // 233 → partial, 1<<9 = 512 bytes
            for i in 0..partials {
                data.extend([1; 512]);
                if i + 1 < partials {
                    data.push(233); // next partial chunk
                } else {
                    data.extend([2, 42, 43]); // final chunk: len=2, two body bytes
                }
            }
            data
        };
        // MAX_PARTIAL_CHUNKS partials + 1 final = MAX_PARTIAL_CHUNKS + 1 → exceeds cap.
        assert!(frames(&build(MAX_PARTIAL_CHUNKS)).is_err());
        // MAX_PARTIAL_CHUNKS - 2 partials + 1 final = MAX_PARTIAL_CHUNKS - 1 → within cap.
        assert!(frames(&build(MAX_PARTIAL_CHUNKS - 2)).is_ok());
    }
}
