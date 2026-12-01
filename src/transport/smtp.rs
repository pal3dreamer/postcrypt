use crate::{
    config::{ListConfig, SmtpConfig},
    crypto::keyring,
};
use anyhow::{Context, Result};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{
    address::Envelope, message::Mailbox, AsyncSmtpTransport, AsyncTransport, Tokio1Executor,
};

pub async fn send(config: &SmtpConfig, body: &[u8], list: &ListConfig) -> Result<()> {
    config.validate()?;
    let certs = keyring::valid_subscriber_certs(
        &list.subscribers_dir,
        &sequoia_openpgp::policy::StandardPolicy::new(),
    )?;
    let mut recipients = Vec::new();
    for cert in &certs {
        for address in keyring::subscriber_addresses(cert) {
            recipients.push(address);
        }
    }
    if recipients.is_empty() {
        anyhow::bail!("no subscriber email addresses found");
    }
    let sender = list
        .address
        .parse::<Mailbox>()
        .context("invalid list address")?
        .email;
    let recipient_addresses = recipients
        .into_iter()
        .map(|address| address.parse().context("invalid subscriber address"))
        .collect::<Result<Vec<_>>>()?;
    let envelope = Envelope::new(Some(sender), recipient_addresses)?;
    let mut builder = if config.starttls {
        AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&config.host)?
    } else {
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
    }
    .port(config.port)
    .timeout(Some(std::time::Duration::from_secs(30)));
    if let Some(name) = &config.helo_name {
        builder = builder.hello_name(lettre::transport::smtp::extension::ClientId::Domain(
            name.clone(),
        ));
    }
    let transport =
        if let (Some(username), Some(password_env)) = (&config.username, &config.password_env) {
            let password = std::env::var(password_env)
                .context("SMTP password environment variable is missing")?;
            builder
                .credentials(Credentials::new(username.clone(), password))
                .build()
        } else {
            builder.build()
        };
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        transport.send_raw(&envelope, body),
    )
    .await
    .context("SMTP relay deadline exceeded")?
    .context("sending message via SMTP")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sequoia_openpgp::{cert::CertBuilder, serialize::Serialize};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

    #[tokio::test]
    async fn sends_raw_message_with_configured_helo_and_envelope() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let cert = CertBuilder::new()
            .add_userid("Alice <alice@example.com>")
            .add_transport_encryption_subkey()
            .generate()?
            .0;
        cert.serialize(&mut std::fs::File::create(temp.path().join("alice.pgp"))?)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut io = BufReader::new(stream);
            io.get_mut()
                .write_all(b"220 localhost SMTP\r\n")
                .await
                .unwrap();
            let mut commands = Vec::new();
            let mut data = Vec::new();
            loop {
                let mut line = String::new();
                if io.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                commands.push(line.clone());
                if line.starts_with("EHLO") {
                    io.get_mut()
                        .write_all(b"250-localhost\r\n250 8BITMIME\r\n")
                        .await
                        .unwrap();
                } else if line == "DATA\r\n" {
                    io.get_mut().write_all(b"354 send data\r\n").await.unwrap();
                    loop {
                        let mut line = String::new();
                        io.read_line(&mut line).await.unwrap();
                        if line == ".\r\n" {
                            break;
                        }
                        data.extend_from_slice(line.as_bytes());
                    }
                    io.get_mut().write_all(b"250 queued\r\n").await.unwrap();
                    break;
                } else {
                    io.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                }
            }
            (commands, data)
        });
        let config = SmtpConfig {
            host: "127.0.0.1".into(),
            port,
            starttls: false,
            username: None,
            password_env: None,
            helo_name: Some("postcrypt.example".into()),
        };
        let list = ListConfig {
            address: "team@example.com".into(),
            display_name: "Team".into(),
            list_id: "team.example.com".into(),
            private_key_path: "unused".into(),
            passphrase_env: None,
            subscribers_dir: temp.path().into(),
            reject_unencrypted: true,
        };
        let body = b"From: team@example.com\r\nSubject: opaque\r\n\r\nbody\r\n";
        send(&config, body, &list).await?;
        let (commands, data) = server.await?;
        assert_eq!(commands[0], "EHLO postcrypt.example\r\n");
        assert!(commands
            .iter()
            .any(|c| c.starts_with("MAIL FROM:<team@example.com>")));
        assert!(commands
            .iter()
            .any(|c| c == "RCPT TO:<alice@example.com>\r\n"));
        assert_eq!(data, body);
        Ok(())
    }

    #[test]
    fn rejects_authentication_without_required_tls() {
        let mut config = SmtpConfig {
            host: "localhost".into(),
            port: 25,
            starttls: false,
            username: Some("user".into()),
            password_env: Some("TEST_SMTP_SECRET".into()),
            helo_name: None,
        };
        assert!(config.validate().is_err());
        config.starttls = true;
        assert!(config.validate().is_ok());
        config.password_env = None;
        assert!(config.validate().is_err());
    }

    #[tokio::test]
    async fn required_starttls_refuses_a_plaintext_server() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut io = BufReader::new(stream);
            io.get_mut().write_all(b"220 test SMTP\r\n").await.unwrap();
            let mut command = String::new();
            io.read_line(&mut command).await.unwrap();
            assert!(command.starts_with("EHLO"));
            io.get_mut().write_all(b"250 test\r\n").await.unwrap();
            // A TLS-required client must not proceed with MAIL or AUTH.
            let mut next = String::new();
            let _ = io.read_line(&mut next).await;
            assert!(!next.starts_with("MAIL") && !next.starts_with("AUTH"));
        });
        let transport = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("127.0.0.1")?
            .port(port)
            .build();
        let envelope = Envelope::new(None, vec!["alice@example.com".parse()?])?;
        assert!(tokio::time::timeout(
            std::time::Duration::from_secs(5),
            transport.send_raw(&envelope, b"Subject: test\r\n\r\nbody\r\n")
        )
        .await?
        .is_err());
        server.await?;
        Ok(())
    }
}
