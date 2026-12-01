//! Only PKESKs are decrypted. Encrypted data is borrowed as opaque wire bytes.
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

pub fn rewrap_armored(
    input: &[u8],
    list: &Cert,
    subscribers: &[Cert],
) -> Result<Vec<u8>, CryptoError> {
    if !input.starts_with(b"-----BEGIN PGP MESSAGE-----") {
        return Err(CryptoError::UnsupportedPacketStructure);
    }
    let mut binary = Vec::new();
    pgp::armor::Reader::from_bytes(
        input,
        pgp::armor::ReaderMode::Tolerant(Some(pgp::armor::Kind::Message)),
    )
    .read_to_end(&mut binary)
    .map_err(parse_error)?;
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
    if !matches!(
        algorithm,
        SymmetricAlgorithm::AES128 | SymmetricAlgorithm::AES192 | SymmetricAlgorithm::AES256
    ) {
        return Err(CryptoError::UnsupportedPacketStructure);
    }
    let mut new_packets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for cert in subscribers {
        if !crate::crypto::keyring::certificate_usable(cert, &policy) {
            tracing::warn!(fingerprint = %cert.fingerprint(), "skipping expired, revoked, or invalid subscriber certificate");
            continue;
        }
        let mut usable = false;
        for key in cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .alive()
            .revoked(false)
            .for_transport_encryption()
        {
            usable = true;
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
        if !usable {
            tracing::warn!(fingerprint = %cert.fingerprint(), "subscriber has no valid encryption key");
        }
    }
    drop(session_key);
    if new_packets.is_empty() {
        return Err(CryptoError::NoValidSubscribers);
    }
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
fn frames(input: &[u8]) -> Result<Vec<Frame<'_>>, CryptoError> {
    let mut result = Vec::new();
    let mut offset = 0;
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
            loop {
                let first = take(input, &mut offset, 1)?[0];
                let (len, partial) = match first {
                    0..=191 => (usize::from(first), false),
                    192..=223 => (
                        ((usize::from(first) - 192) << 8)
                            + usize::from(take(input, &mut offset, 1)?[0])
                            + 192,
                        false,
                    ),
                    224..=254 => (1usize << (first & 31), true),
                    255 => {
                        let b = take(input, &mut offset, 4)?;
                        (u32::from_be_bytes(b.try_into().unwrap()) as usize, false)
                    }
                };
                if partial && (tag != 18 || (offset == start + 2 && len < 512)) {
                    return Err(CryptoError::UnsupportedPacketStructure);
                }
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
            let len = take(input, &mut offset, width)?
                .iter()
                .fold(0usize, |n, b| (n << 8) | usize::from(*b));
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
        for data in [&[0xc1][..], &[0xc1, 255, 0], &[0xc1, 4, 1], &[0xd2, 233, 1]] {
            assert!(frames(data).is_err());
        }
    }
    #[test]
    fn examines_trailing_packets() {
        assert_eq!(frames(&[0xd2, 1, 1, 0xcb, 1, 0]).unwrap().len(), 2);
        assert!(frames(&[0xd2, 1, 1, 0]).is_err());
    }
}
