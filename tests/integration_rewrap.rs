use anyhow::{bail, Result};
use pgp::{
    cert::CertBuilder,
    crypto::SessionKey,
    parse::{stream::*, Parse},
    policy::StandardPolicy,
    serialize::{stream::*, Serialize},
    types::SymmetricAlgorithm,
    Cert, KeyHandle,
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
        .set_profile(pgp::Profile::RFC4880)?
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
        let message = Encryptor::for_recipients(
            message,
            list.keys()
                .with_policy(&policy, None)
                .for_transport_encryption()
                // Exercise the gateway's v3 PKESK / SEIPDv1 compatibility profile.
                .map(|key| Recipient::new(pgp::types::Features::empty(), None, key.key())),
        )
        .build()?;
        let message = Signer::new(message, pair)?.build()?;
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
    fn decrypt(
        &mut self,
        pkesks: &[pgp::packet::PKESK],
        _: &[pgp::packet::SKESK],
        hint: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> pgp::Result<Option<Cert>> {
        for key in self.recipient.keys().unencrypted_secret() {
            let mut pair = key.key().clone().into_keypair()?;
            for pkesk in pkesks {
                if let Some((algo, sk)) = pkesk.decrypt(&mut pair, hint) {
                    if decrypt(algo, &sk) {
                        return Ok(Some(self.recipient.clone()));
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
    let manifest = [("alice", &alice), ("bob", &bob), ("charlie", &charlie)].iter().map(|(name, cert)| format!("[[subscribers]]\naddress = \"{name}@example.com\"\ncertificate = \"{name}.pgp\"\nfingerprint = \"{}\"\n", cert.fingerprint())).collect::<String>();
    fs::write(subs.join("subscribers.toml"), manifest)?;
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
    let prepared = pgpmime::prepare(raw.as_bytes(), &config)?;
    let mut addresses = prepared
        .recipients
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    addresses.sort();
    assert_eq!(
        addresses,
        [
            "alice@example.com",
            "bob@example.com",
            "charlie@example.com"
        ]
    );
    // Delivery addresses survive a membership change after processing.
    fs::remove_file(config.subscribers_dir.join("subscribers.toml"))?;
    let output = prepared.message;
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
    assert!(headers.contains("Alice via Security Team"));
    assert!(headers.contains("<team@example.com>"));
    assert!(headers.contains("Reply-To: alice@example.com"));
    assert!(!headers.contains("DKIM-Signature"));
    assert!(headers.contains("Message-ID: <original@example.com>"));
    assert!(pgpmime::process(&output, &config)
        .unwrap_err()
        .to_string()
        .contains("loop marker"));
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
fn skips_revoked_and_expired_subscribers() -> Result<()> {
    let list = cert("team@example.com")?;
    let alice = cert("alice@example.com")?;
    let (revoked, revocation) = CertBuilder::new()
        .add_userid("revoked@example.com")
        .add_transport_encryption_subkey()
        .generate()?;
    let (revoked, _) = revoked.insert_packets(revocation)?;
    let expired = CertBuilder::new()
        .set_creation_time(std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
        .set_validity_period(std::time::Duration::from_secs(3600))
        .add_transport_encryption_subkey()
        .generate()?
        .0;
    let encrypted = encrypt(&list, &alice, b"still confidential")?;
    let output = rewrap_armored(
        &encrypted,
        &list,
        &[revoked.clone(), expired.clone(), alice.clone()],
    )?;
    assert_eq!(decrypt(&output, &alice, &alice)?, b"still confidential");
    assert!(decrypt(&output, &revoked, &alice).is_err());
    assert!(decrypt(&output, &expired, &alice).is_err());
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

#[test]
#[ignore = "requires GnuPG; run cargo test --test integration_rewrap -- --ignored"]
fn gnupg_bidirectional_interoperability() -> Result<()> {
    use std::process::Command;
    fn run(home: &std::path::Path, args: &[&str]) -> Result<std::process::Output> {
        let output = Command::new("gpg")
            .arg("--homedir")
            .arg(home)
            .args([
                "--batch",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .output()?;
        if !output.status.success() {
            bail!("GnuPG failed: {}", String::from_utf8_lossy(&output.stderr));
        }
        Ok(output)
    }
    let temp = tempfile::tempdir()?;
    let home = temp.path().join("gnupg");
    fs::create_dir(&home)?;
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700))?;
    let list = cert("team@example.com")?;
    let alice = cert("alice@example.com")?;
    let bob = cert("bob@example.com")?;
    let list_key = temp.path().join("list.pgp");
    let alice_key = temp.path().join("alice.pgp");
    let bob_key = temp.path().join("bob.pgp");
    list.as_tsk().serialize(&mut fs::File::create(&list_key)?)?;
    alice.as_tsk().serialize(&mut fs::File::create(&alice_key)?)?;
    bob.as_tsk().serialize(&mut fs::File::create(&bob_key)?)?;
    run(&home, &["--import", list_key.to_str().unwrap()])?;
    run(&home, &["--import", alice_key.to_str().unwrap()])?;
    run(&home, &["--import", bob_key.to_str().unwrap()])?;
    let text =
        b"Content-Type: text/plain\r\n\r\nInteroperable signed mail.\r\n\r\nSecond paragraph.\r\n";
    let plain = temp.path().join("plain");
    fs::write(&plain, text)?;
    let incoming = temp.path().join("incoming.asc");
    run(
        &home,
        &[
            "--trust-model",
            "always",
            "--cipher-algo",
            "AES256",
            "--compress-algo",
            "zlib",
            "--armor",
            "--local-user",
            &alice.fingerprint().to_hex(),
            "--recipient",
            &list.fingerprint().to_hex(),
            "--output",
            incoming.to_str().unwrap(),
            "--sign",
            "--encrypt",
            plain.to_str().unwrap(),
        ],
    )?;
    let encrypted = fs::read(incoming)?;
    let forwarded = rewrap_armored(&encrypted, &list, std::slice::from_ref(&bob))?;
    assert_eq!(seip(&forwarded), seip(&encrypted));
    assert_eq!(decrypt(&forwarded, &bob, &alice)?, text);
    let sequoia = encrypt(&list, &alice, text)?;
    let forwarded = rewrap_armored(&sequoia, &list, std::slice::from_ref(&bob))?;
    let outbound = temp.path().join("outbound.asc");
    fs::write(&outbound, &forwarded)?;
    // Remove the list and sender secrets to prove GnuPG uses Bob's secret key.
    run(
        &home,
        &[
            "--yes",
            "--delete-secret-keys",
            &list.fingerprint().to_hex(),
            &alice.fingerprint().to_hex(),
        ],
    )?;
    let output = run(
        &home,
        &["--status-fd", "2", "--decrypt", outbound.to_str().unwrap()],
    )?;
    assert_eq!(output.stdout, text);
    let status = String::from_utf8_lossy(&output.stderr);
    assert!(
        status
            .lines()
            .any(|line| line.starts_with("[GNUPG:] VALIDSIG ")
                && (line.ends_with(&alice.fingerprint().to_hex())
                    || line.split_whitespace().nth(2)
                        == Some(alice.fingerprint().to_hex().as_str()))),
        "{status}"
    );
    assert_eq!(seip(&forwarded), seip(&sequoia));
    Ok(())
}
