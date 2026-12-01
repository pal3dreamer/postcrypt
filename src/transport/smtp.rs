use crate::{config::{ListConfig, SmtpConfig}, crypto::keyring};
use anyhow::{Context, Result};
use lettre::{message::Mailbox, address::Envelope, AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use lettre::transport::smtp::authentication::Credentials;

pub async fn send(config: &SmtpConfig, body: &[u8], list: &ListConfig) -> Result<()> {
    let certs = keyring::valid_subscriber_certs(&list.subscribers_dir, &sequoia_openpgp::policy::StandardPolicy::new())?;
    let mut recipients = Vec::new();
    for cert in &certs { for address in keyring::subscriber_addresses(cert) { recipients.push(address); } }
    if recipients.is_empty() { anyhow::bail!("no subscriber email addresses found"); }
    let sender = list.address.parse::<Mailbox>().context("invalid list address")?.email;
    let recipient_addresses = recipients.into_iter().map(|address| address.parse().context("invalid subscriber address")).collect::<Result<Vec<_>>>()?;
    let envelope = Envelope::new(Some(sender), recipient_addresses)?;
    let builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host).port(config.port);
    let transport = if let (Some(username), Some(password_env)) = (&config.username, &config.password_env) {
        let password = std::env::var(password_env).context("SMTP password environment variable is missing")?;
        builder.credentials(Credentials::new(username.clone(), password)).build()
    } else { builder.build() };
    transport.send_raw(&envelope, body).await.context("sending message via SMTP")?;
    Ok(())
}
