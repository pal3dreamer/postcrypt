use crate::error::CryptoError;
use sequoia_openpgp as openpgp;
use openpgp::{crypto::SessionKey, packet::Packet, parse::{PacketParserBuilder, PacketParserResult, Parse}, policy::StandardPolicy, serialize::Marshal, types::SymmetricAlgorithm, Cert};
use std::io::{Cursor, Read, Write};

pub fn rewrap_armored(input: &[u8], list: &Cert, subscribers: &[Cert]) -> Result<Vec<u8>, CryptoError> {
    let mut binary = Vec::new();
    let mut armor = openpgp::armor::Reader::from_bytes(input, openpgp::armor::ReaderMode::Tolerant(None));
    armor.read_to_end(&mut binary).map_err(|e| CryptoError::Parse(e.to_string()))?;
    rewrap_binary(&binary, list, subscribers)
}

fn rewrap_binary(binary: &[u8], list: &Cert, subscribers: &[Cert]) -> Result<Vec<u8>, CryptoError> {
    let policy = StandardPolicy::new();
    let secret = list.keys().unencrypted_secret().with_policy(&policy, None).supported().alive().revoked(false)
        .for_transport_encryption().secret().next().ok_or(CryptoError::NoMatchingListKey)?;
    let mut decryptor = secret.key().clone().into_keypair().map_err(|e| CryptoError::KeyPolicy(e.to_string()))?;
    let chunks = split_packets(binary)?;
    let mut pkesks = Vec::new();
    let mut seip_raw = None;
    for chunk in chunks {
        let tag = chunk[0] >> 2;
        if tag == 18 { if seip_raw.replace(chunk).is_some() { return Err(CryptoError::UnsupportedPacketStructure); } continue; }
        if tag != 1 { return Err(CryptoError::UnsupportedPacketStructure); }
        let parser = PacketParserBuilder::from_bytes(&chunk).map_err(|e| CryptoError::Parse(e.to_string()))?.build()
            .map_err(|e| CryptoError::Parse(e.to_string()))?;
        if let PacketParserResult::Some(pp) = parser { let (packet, _) = pp.next().map_err(|e| CryptoError::Parse(e.to_string()))?; if let Packet::PKESK(pkesk) = packet { pkesks.push(pkesk); } else { return Err(CryptoError::UnsupportedPacketStructure); } }
    }
    let seip_raw = seip_raw.ok_or(CryptoError::UnsupportedPacketStructure)?;
    let mut decrypted = None;
    for pkesk in &pkesks {
        if let Some(value) = pkesk.decrypt(&mut decryptor, None) { decrypted = Some(value); break; }
    }
    let (algo, session_key): (SymmetricAlgorithm, SessionKey) = decrypted.ok_or(CryptoError::NoMatchingListKey)?;
    let mut new_packets = Vec::new();
    for cert in subscribers {
        let key = cert.keys().with_policy(&policy, None).supported().alive().revoked(false)
            .for_transport_encryption().next();
        let Some(key) = key else { tracing::warn!(fingerprint = %cert.fingerprint(), "subscriber has no valid encryption subkey"); continue; };
        let packet = openpgp::packet::pkesk::PKESK3::for_recipient(algo, &session_key, key.key())
            .map_err(|e| CryptoError::Serialize(e.to_string()))?;
        new_packets.push(Packet::from(packet));
    }
    if new_packets.is_empty() { return Err(CryptoError::NoValidSubscribers); }
    let mut out = Vec::new();
    for packet in new_packets { packet.serialize(&mut out).map_err(|e| CryptoError::Serialize(e.to_string()))?; }
    out.extend_from_slice(&seip_raw);
    let mut armored = Vec::new();
    let message = openpgp::serialize::stream::Message::new(Cursor::new(&mut armored));
    let mut armorer = openpgp::serialize::stream::Armorer::new(message).build().map_err(|e| CryptoError::Serialize(e.to_string()))?;
    armorer.write_all(&out).map_err(|e| CryptoError::Serialize(e.to_string()))?;
    armorer.finalize().map_err(|e| CryptoError::Serialize(e.to_string()))?;
    Ok(armored)
}

fn split_packets(input: &[u8]) -> Result<Vec<Vec<u8>>, CryptoError> {
    let mut result = Vec::new(); let mut offset = 0;
    while offset < input.len() {
        let start = offset; let header = input[offset]; offset += 1;
        if header & 0x80 == 0 { return Err(CryptoError::Parse("invalid packet header".into())); }
        let (tag, body_len) = if header & 0x40 != 0 {
            let tag = header & 0x3f; let (len, used) = read_new_len(&input[offset..])?; offset += used; (tag, len)
        } else {
            let tag = (header >> 2) & 0x0f; let kind = header & 3;
            if kind == 3 { return Err(CryptoError::UnsupportedPacketStructure); }
            let width = [1usize, 2, 4][kind as usize]; if input.len() < offset + width { return Err(CryptoError::Parse("truncated packet length".into())); }
            let len = input[offset..offset + width].iter().fold(0usize, |n, b| (n << 8) | *b as usize); offset += width; (tag, len)
        };
        if input.len() < offset + body_len { return Err(CryptoError::Parse("truncated packet body".into())); }
        offset += body_len; result.push(input[start..offset].to_vec()); if tag == 18 { break; }
    }
    Ok(result)
}

fn read_new_len(input: &[u8]) -> Result<(usize, usize), CryptoError> {
    let first = *input.first().ok_or_else(|| CryptoError::Parse("missing packet length".into()))?;
    if first < 192 { Ok((first as usize, 1)) }
    else if first < 224 { let second = *input.get(1).ok_or_else(|| CryptoError::Parse("truncated packet length".into()))?; Ok((((first as usize - 192) << 8) + second as usize + 192, 2)) }
    else if first == 255 { if input.len() < 5 { Err(CryptoError::Parse("truncated packet length".into())) } else { Ok((u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize, 5)) } }
    else { Err(CryptoError::UnsupportedPacketStructure) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_new_format_packets() {
        let bytes = [0xc1, 0x03, 1, 2, 3, 0xd2, 0x01, 9];
        let packets = split_packets(&bytes).unwrap();
        assert_eq!(packets, vec![vec![0xc1, 0x03, 1, 2, 3], vec![0xd2, 0x01, 9]]);
    }

    #[test]
    fn rejects_truncated_packet() {
        assert!(split_packets(&[0xc1, 0x04, 1]).is_err());
    }
}
