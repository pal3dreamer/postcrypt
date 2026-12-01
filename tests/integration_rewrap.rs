use anyhow::{bail, Result};
use pgp::{
    cert::CertBuilder,
    crypto::SessionKey,
    parse::{stream::*, Parse},
    policy::StandardPolicy,
    serialize::{stream::*, Serialize},
    types::SymmetricAlgorithm,
    Cert, Fingerprint, KeyHandle,
};
use postcrypt::{config::ListConfig, crypto::rewrap::rewrap_armored, mime::pgpmime};
use sequoia_openpgp as pgp;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
};

fn cert(address: &str) -> Result<Cert> {
    Ok(CertBuilder::new()
        .add_userid(address)
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?
        .0)
}

fn encrypt(list: &Cert, signer: &Cert, text: &[u8]) -> Result<Vec<u8>> {
    let policy = StandardPolicy::new();
    let pair = signer
        .keys()
        .unencrypted_secret()
        .with_policy(&policy, None)
        .for_signing()
        .next()
        .unwrap()
        .key()
        .clone()
        .into_keypair()?;
    let mut output = Vec::new();
    {
        let message = Armorer::new(Message::new(&mut output)).build()?;
        let message = Encryptor2::for_recipients(
            message,
            list.keys()
                .with_policy(&policy, None)
                .for_transport_encryption(),
        )
        .build()?;
        let message = Signer::new(message, pair).build()?;
        let mut message = LiteralWriter::new(message).build()?;
        message.write_all(text)?;
        message.finalize()?;
    }
    Ok(output)
}

struct Helper {
    recipient: Cert,
    signer: Cert,
}
impl VerificationHelper for Helper {
    fn get_certs(&mut self, _: &[KeyHandle]) -> pgp::Result<Vec<Cert>> {
        Ok(vec![self.signer.clone()])
    }
    fn check(&mut self, structure: MessageStructure) -> pgp::Result<()> {
        let mut good = false;
        for layer in structure.iter() {
            if let MessageLayer::SignatureGroup { results } = layer {
                for result in results {
                    let signature = result
                        .as_ref()
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    if signature.ka.cert().fingerprint() != self.signer.fingerprint() {
                        bail!("wrong signer");
                    }
                    good = true;
                }
            }
        }
        if !good {
            bail!("missing verified signature");
        }
        Ok(())
    }
}
impl DecryptionHelper for Helper {
    fn decrypt<D>(
        &mut self,
        pkesks: &[pgp::packet::PKESK],
        _: &[pgp::packet::SKESK],
        hint: Option<SymmetricAlgorithm>,
        mut decrypt: D,
    ) -> pgp::Result<Option<Fingerprint>>
    where
        D: FnMut(SymmetricAlgorithm, &SessionKey) -> bool,
    {
        for key in self.recipient.keys().unencrypted_secret() {
            let mut pair = key.key().clone().into_keypair()?;
            for pkesk in pkesks {
                if let Some((algo, sk)) = pkesk.decrypt(&mut pair, hint) {
                    if decrypt(algo, &sk) {
                        return Ok(Some(self.recipient.fingerprint()));
                    }
                }
            }
        }
        bail!("no recipient key")
    }
}
fn decrypt(input: &[u8], recipient: &Cert, signer: &Cert) -> Result<Vec<u8>> {
    let policy = StandardPolicy::new();
    let mut decryptor = DecryptorBuilder::from_bytes(input)?.with_policy(
        &policy,
        None,
        Helper {
            recipient: recipient.clone(),
            signer: signer.clone(),
        },
    )?;
    let mut output = Vec::new();
    decryptor.read_to_end(&mut output)?;
    Ok(output)
}
fn dearmor(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    pgp::armor::Reader::from_bytes(input, None)
        .read_to_end(&mut out)
        .unwrap();
    out
}
// Independent scanner skips definite-length PKESKs, then captures every byte
// of the final SEIPD packet, including any partial-body framing.
fn seip(input: &[u8]) -> Vec<u8> {
    let data = dearmor(input);
    let mut offset = 0;
    loop {
        let start = offset;
        let header = data[offset];
        offset += 1;
        let tag = if header & 64 != 0 {
            header & 63
        } else {
            header >> 2 & 15
        };
        if tag == 18 {
            return data[start..].to_vec();
        }
        assert_eq!(tag, 1);
        let length = if header & 64 != 0 {
            let first = data[offset];
            offset += 1;
            match first {
                0..=191 => first as usize,
                192..=223 => {
                    let n = ((first as usize - 192) << 8) + data[offset] as usize + 192;
                    offset += 1;
                    n
                }
                255 => {
                    let n = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap());
                    offset += 4;
                    n as usize
                }
                _ => panic!("partial PKESK"),
            }
        } else {
            let width = 1 << (header & 3);
            let n = data[offset..offset + width]
                .iter()
                .fold(0usize, |n, b| n * 256 + *b as usize);
            offset += width;
            n
        };
        offset += length;
    }
}

#[test]
fn signed_mime_forwarding_preserves_ciphertext_and_signature() -> Result<()> {
    let list = cert("team@example.com")?;
    let alice = cert("alice@example.com")?;
    let bob = cert("bob@example.com")?;
    let charlie = cert("charlie@example.com")?;
    let eve = cert("eve@example.com")?;
    let text = format!(
        "Content-Type: text/plain\r\n\r\nFirst paragraph.\r\n\r\n{}\r\nLast paragraph.\r\n",
        "Secret message. ".repeat(5000)
    );
    let encrypted = encrypt(&list, &alice, text.as_bytes())?;
    let temp = tempfile::tempdir()?;
    let key = temp.path().join("list.asc");
    list.as_tsk().serialize(&mut fs::File::create(&key)?)?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    let subs = temp.path().join("subscribers");
    fs::create_dir(&subs)?;
    for (name, cert) in [("alice", &alice), ("bob", &bob), ("charlie", &charlie)] {
        cert.serialize(&mut fs::File::create(subs.join(format!("{name}.pgp")))?)?;
    }
    let config = ListConfig {
        address: "team@example.com".into(),
        display_name: "Security Team".into(),
        list_id: "team.example.com".into(),
        private_key_path: key,
        passphrase_env: None,
        subscribers_dir: subs,
        reject_unencrypted: true,
    };
    let raw = format!("From: Alice <alice@example.com>\r\nSubject: signed secret\r\nMessage-ID: <original@example.com>\r\nDKIM-Signature: invalid\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=\"test\"\r\n\r\n--test\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--test\r\nContent-Type: application/octet-stream\r\n\r\n{}\r\n--test--\r\n", std::str::from_utf8(&encrypted)?);
    let output = pgpmime::process(raw.as_bytes(), &config)?;
    let parsed = mail_parser::MessageParser::default()
        .parse(&output)
        .unwrap();
    let payload = parsed
        .parts
        .iter()
        .find(|p| p.contents().starts_with(b"-----BEGIN PGP MESSAGE-----"))
        .unwrap()
        .contents();
    assert_eq!(seip(&encrypted), seip(payload));
    for recipient in [&alice, &bob, &charlie] {
        assert_eq!(decrypt(payload, recipient, &alice)?, text.as_bytes());
    }
    for recipient in [&list, &eve] {
        assert!(decrypt(payload, recipient, &alice).is_err());
    }
    let headers = std::str::from_utf8(&output)?
        .split("\r\n\r\n")
        .next()
        .unwrap();
    assert!(headers.contains("From: Alice via Security Team <team@example.com>"));
    assert!(headers.contains("Reply-To: alice@example.com"));
    assert!(!headers.contains("DKIM-Signature"));
    assert!(headers.contains("Message-ID: <original@example.com>"));
    let error = pgpmime::process(b"From: alice@example.com\r\n\r\nplaintext", &config).unwrap_err();
    assert!(matches!(
        error.downcast_ref::<postcrypt::error::PolicyViolation>(),
        Some(postcrypt::error::PolicyViolation::EncryptionRequired)
    ));
    Ok(())
}

#[test]
fn rejects_unsupported_and_trailing_packets() -> Result<()> {
    let list = cert("team@example.com")?;
    let alice = cert("alice@example.com")?;
    let encrypted = encrypt(&list, &alice, b"hello")?;
    assert!(rewrap_armored(&encrypted, &list, &[]).is_err());
    let mut binary = dearmor(&encrypted);
    binary.extend([0xcb, 1, 0]);
    let mut armored = Vec::new();
    {
        let mut writer = pgp::armor::Writer::new(&mut armored, pgp::armor::Kind::Message)?;
        writer.write_all(&binary)?;
        writer.finalize()?;
    }
    assert!(rewrap_armored(&armored, &list, &[alice]).is_err());
    Ok(())
}

#[test]
fn skips_unusable_subscribers_and_rejects_wrong_list_key() -> Result<()> {
    let list = cert("team@example.com")?;
    let alice = cert("alice@example.com")?;
    let outsider = cert("eve@example.com")?;
    let unusable = CertBuilder::new()
        .add_userid("no-encryption@example.com")
        .generate()?
        .0;
    let encrypted = encrypt(&list, &alice, b"verified content")?;
    assert!(rewrap_armored(&encrypted, &outsider, std::slice::from_ref(&alice)).is_err());
    assert!(rewrap_armored(&encrypted, &list, std::slice::from_ref(&unusable)).is_err());
    let output = rewrap_armored(&encrypted, &list, &[unusable, alice.clone(), alice.clone()])?;
    assert_eq!(decrypt(&output, &alice, &alice)?, b"verified content");
    assert_eq!(seip(&output), seip(&encrypted));
    Ok(())
}

#[test]
fn rejects_non_message_packet_structures() -> Result<()> {
    let list = cert("team@example.com")?;
    let alice = cert("alice@example.com")?;
    for bytes in [
        vec![],
        vec![0xcb, 1, 0],             // Literal
        vec![0xc3, 1, 4],             // SKESK
        vec![0xd2, 1, 1],             // No PKESK
        vec![0xc1, 255, 0],           // Truncated length
        vec![0xd2, 1, 2],             // Unsupported SEIPD version
        vec![0xd2, 1, 1, 0xd2, 1, 1], // Multiple payloads
    ] {
        let mut armored = Vec::new();
        {
            let mut writer = pgp::armor::Writer::new(&mut armored, pgp::armor::Kind::Message)?;
            writer.write_all(&bytes)?;
            writer.finalize()?;
        }
        assert!(rewrap_armored(&armored, &list, std::slice::from_ref(&alice)).is_err());
    }
    Ok(())
}
