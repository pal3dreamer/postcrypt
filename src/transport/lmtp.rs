use anyhow::Result;
use std::path::Path;
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader}, net::{TcpListener, TcpStream}};
use crate::config::Config;

pub async fn serve(path: &Path) -> Result<()> {
    let config = Config::load(path)?;
    config.validate()?;
    if let Some(socket) = &config.server.lmtp_unix_socket {
        let _ = std::fs::remove_file(socket);
        let listener = tokio::net::UnixListener::bind(socket)?;
        loop { let (stream, _) = listener.accept().await?; let config = config.clone(); tokio::spawn(async move { if let Err(error) = handle_unix(stream, config).await { tracing::warn!(%error, "LMTP session failed"); } }); }
    }
    let listener = TcpListener::bind(&config.server.lmtp_listen).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let config = config.clone();
        tokio::spawn(async move { if let Err(error) = handle(stream, config).await { tracing::warn!(%error, "LMTP session failed"); } });
    }
}

async fn handle_unix(stream: tokio::net::UnixStream, config: Config) -> Result<()> {
    let (read, write) = stream.into_split();
    handle_parts(read, write, config).await
}

async fn handle(stream: TcpStream, config: Config) -> Result<()> {
    let (read, write) = stream.into_split();
    handle_parts(read, write, config).await
}

async fn handle_parts<R, W>(read: R, mut write: W, config: Config) -> Result<()>
where R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin {
    let mut reader = BufReader::new(read);
    write.write_all(b"220 postcrypt LMTP ready\r\n").await?;
    let mut line = String::new();
    let mut sender = String::new();
    let mut recipients = Vec::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 { break; }
        let command = line.trim_end_matches(['\r', '\n']);
        let upper = command.to_ascii_uppercase();
        if upper.starts_with("LHLO") { write.write_all(b"250-postcrypt\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-ENHANCEDSTATUSCODES\r\n250 HELP\r\n").await?; }
        else if upper.starts_with("MAIL FROM:") { sender = command[10..].trim().to_string(); recipients.clear(); write.write_all(b"250 2.1.0 OK\r\n").await?; }
        else if upper.starts_with("RCPT TO:") { recipients.push(command[8..].trim().to_string()); write.write_all(b"250 2.1.5 OK\r\n").await?; }
        else if upper == "RSET" { sender.clear(); recipients.clear(); write.write_all(b"250 2.0.0 OK\r\n").await?; }
        else if upper == "NOOP" { write.write_all(b"250 2.0.0 OK\r\n").await?; }
        else if upper == "QUIT" { write.write_all(b"221 2.0.0 Bye\r\n").await?; break; }
        else if upper == "DATA" {
            write.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n").await?;
            let mut data = Vec::new();
            loop { line.clear(); reader.read_line(&mut line).await?; if line == ".\r\n" || line == ".\n" { break; } data.extend_from_slice(line.as_bytes()); }
            let list_address = recipients.first().map(|r| r.trim_matches(['<', '>']).to_string()).unwrap_or_default();
            let status = if let Some(list) = config.list(&list_address) {
                match crate::mime::pgpmime::process(&data, list) {
                    Ok(outbound) => match crate::transport::smtp::send(&config.smtp, &outbound, list).await {
                        Ok(()) => "250 2.0.0 Accepted\r\n",
                        Err(error) => { tracing::warn!(%error, "subscriber relay failed"); "451 4.3.0 Temporary relay failure\r\n" }
                    },
                    Err(error) => { tracing::warn!(%error, "message rejected"); "550 5.7.1 Encrypted message required\r\n" }
                }
            } else { "550 5.1.1 Unknown list\r\n" };
            for _ in &recipients { write.write_all(status.as_bytes()).await?; }
        } else { write.write_all(b"502 5.5.2 Command not implemented\r\n").await?; }
    }
    let _ = sender;
    Ok(())
}
