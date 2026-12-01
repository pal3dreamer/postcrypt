use anyhow::Result;
use postcrypt::{
    config::{Config, ListConfig, ServerConfig, SmtpConfig},
    crypto::keyring,
};
use sequoia_openpgp::{cert::CertBuilder, serialize::Serialize};
use std::{fs, os::unix::fs::PermissionsExt};

fn fixture() -> Result<(tempfile::TempDir, Config)> {
    let temp = tempfile::tempdir()?;
    let list = CertBuilder::new()
        .add_userid("team@example.com")
        .add_transport_encryption_subkey()
        .set_password(Some("list-passphrase".into()))
        .generate()?
        .0;
    let alice = CertBuilder::new()
        .add_userid("Unrelated UID <untrusted@example.org>")
        .add_transport_encryption_subkey()
        .generate()?
        .0;
    let key = temp.path().join("secret.pgp");
    list.as_tsk().serialize(&mut fs::File::create(&key)?)?;
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))?;
    alice.serialize(&mut fs::File::create(temp.path().join("alice.pgp"))?)?;
    fs::write(temp.path().join("subscribers.toml"), format!("[[subscribers]]\naddress = 'alice@example.com'\ncertificate = 'alice.pgp'\nfingerprint = '{}'\n", alice.fingerprint()))?;
    // Decrypt with an explicit passphrase for this fixture without mutating process env.
    let unlocked = keyring::load_secret_key(&key, Some("list-passphrase"))?;
    unlocked.as_tsk().serialize(&mut fs::File::create(&key)?)?;
    let config = Config {
        server: ServerConfig {
            lmtp_listen: "127.0.0.1:2424".into(),
            lmtp_unix_socket: None,
            lmtp_unix_allowed_uids: None,
            max_message_size: 10000,
            connection_timeout_seconds: 10,
            max_connections: 2,
            max_recipients: 2,
            max_connections_per_second: 50,
        },
        smtp: SmtpConfig {
            host: "localhost".into(),
            port: 25,
            starttls: false,
            username: None,
            password_env: None,
            helo_name: None,
        },
        lists: vec![ListConfig {
            address: "team@example.com".into(),
            display_name: "Team".into(),
            list_id: "team.example.com".into(),
            private_key_path: key,
            passphrase_env: None,
            subscribers_dir: temp.path().into(),
            reject_unencrypted: true,
        }],
    };
    Ok((temp, config))
}

#[test]
fn validates_keys_and_pinned_addresses() -> Result<()> {
    let (temp, config) = fixture()?;
    config.validate()?;
    let snapshot = keyring::load_subscribers(temp.path(), true)?;
    assert_eq!(snapshot.addresses[0].to_string(), "alice@example.com");
    assert!(keyring::load_secret_key(
        &config.lists[0].private_key_path,
        Some("unused-on-unencrypted-key")
    )
    .is_ok());
    Ok(())
}

#[test]
fn rejects_mismatched_fingerprints_and_missing_manifest() -> Result<()> {
    let (temp, config) = fixture()?;
    let path = temp.path().join("subscribers.toml");
    let original = fs::read_to_string(&path)?;
    let replacement = CertBuilder::new().generate()?.0.fingerprint().to_hex();
    let mut value: toml::Value = original.parse()?;
    value["subscribers"][0]["fingerprint"] = replacement.into();
    fs::write(&path, toml::to_string(&value)?)?;
    assert!(config
        .validate()
        .unwrap_err()
        .to_string()
        .contains("fingerprint mismatch"));
    fs::remove_file(path)?;
    assert!(config.validate().is_err());
    Ok(())
}

#[test]
fn rejects_permissions_duplicate_lists_and_header_injection() -> Result<()> {
    let (_temp, mut config) = fixture()?;
    config.lists[0].display_name = "Team\r\nBcc: eve@example.com".into();
    assert!(config.validate().is_err());
    config.lists[0].display_name = "Team".into();
    config.lists.push(config.lists[0].clone());
    assert!(config.validate().is_err());
    config.lists.pop();
    fs::set_permissions(
        &config.lists[0].private_key_path,
        fs::Permissions::from_mode(0o644),
    )?;
    assert!(config.validate().is_err());
    Ok(())
}

#[test]
fn rejects_wrong_passphrase_and_public_only_list() -> Result<()> {
    let (temp, mut config) = fixture()?;
    let encrypted = CertBuilder::new()
        .add_transport_encryption_subkey()
        .set_password(Some("correct".into()))
        .generate()?
        .0;
    let key = temp.path().join("encrypted.pgp");
    encrypted.as_tsk().serialize(&mut fs::File::create(&key)?)?;
    assert!(keyring::load_secret_key(&key, Some("wrong")).is_err());
    encrypted.serialize(&mut fs::File::create(&config.lists[0].private_key_path)?)?;
    assert!(config.validate().is_err());
    config.lists[0].private_key_path = key;
    fs::set_permissions(
        &config.lists[0].private_key_path,
        fs::Permissions::from_mode(0o600),
    )?;
    assert!(config.validate().is_err());
    Ok(())
}

#[test]
fn cli_checks_keys_and_returns_postfix_exit_codes() -> Result<()> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let (temp, config) = fixture()?;
    let file = temp.path().join("config.toml");
    fs::write(&file, format!("[server]\nlmtp_listen = '127.0.0.1:2424'\n[smtp]\nhost = 'localhost'\nport = 25\n[[lists]]\naddress = 'team@example.com'\ndisplay_name = 'Team'\nlist_id = 'team.example.com'\nprivate_key_path = '{}'\nsubscribers_dir = '{}'\nreject_unencrypted = true\n", config.lists[0].private_key_path.display(), temp.path().display()))?;
    let executable = env!("CARGO_BIN_EXE_postcrypt");
    let checked = Command::new(executable)
        .args(["check", "--config"])
        .arg(&file)
        .output()?;
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let unknown = Command::new(executable)
        .args(["pipe", "--config"])
        .arg(&file)
        .args(["--list", "unknown@example.com", "--stdout"])
        .output()?;
    assert_eq!(unknown.status.code(), Some(67));
    let mut child = Command::new(executable)
        .args(["pipe", "--config"])
        .arg(&file)
        .args(["--list", "team@example.com", "--stdout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"From: alice@example.com\r\n\r\nplaintext")?;
    let output = child.wait_with_output()?;
    assert_eq!(output.status.code(), Some(69));
    assert!(output.stdout.is_empty());
    fs::remove_file(temp.path().join("subscribers.toml"))?;
    let invalid = Command::new(executable)
        .args(["check", "--config"])
        .arg(&file)
        .output()?;
    assert_eq!(invalid.status.code(), Some(75));
    Ok(())
}
