//! Bounded LMTP transport. Only a trusted local MTA should access this listener.
use crate::{
    config::Config,
    error::{CryptoError, MimeError, PolicyViolation},
};
use anyhow::{Context, Result};
use std::{
    future::Future,
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};

/// Global new-connection rate limiter (fixed-window). Prevents connection-
/// flooding DoS that would otherwise exhaust the session semaphore.
struct RateLimiter {
    state: Mutex<(std::time::Instant, usize)>,
    max: usize,
}

impl RateLimiter {
    fn new(max: usize) -> Self {
        Self {
            state: Mutex::new((std::time::Instant::now(), 0)),
            max,
        }
    }
    /// Returns true if a new connection is allowed.
    fn allow(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        let (window_start, count) = *state;
        let now = std::time::Instant::now();
        if now.duration_since(window_start) >= Duration::from_secs(1) {
            *state = (now, 1);
            return true;
        }
        if count >= self.max {
            return false;
        }
        *state = (window_start, count + 1);
        true
    }
}

/// Check the peer's Unix credentials (SO_PEERCRED) against the allowed UIDs.
/// Default: only the process's own effective UID may connect. This enforces
/// the caller identity on the Unix socket independently of directory permissions.
fn unix_peer_allowed(stream: &UnixStream, allowed_uids: Option<&[u32]>) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let uid = cred.uid();
    match allowed_uids {
        Some(uids) => uids.contains(&uid),
        // Safety: geteuid() is always safe to call; it has no side effects.
        None => uid == unsafe { libc::geteuid() },
    }
}

/// Temporarily set umask to restrict socket permissions during creation.
/// Returns a guard that restores the original umask on drop.
#[cfg(unix)]
struct UmaskGuard {
    old_umask: libc::mode_t,
}

#[cfg(unix)]
impl UmaskGuard {
    fn new(new_umask: libc::mode_t) -> Self {
        // Safety: umask is a simple syscall that only manipulates process state.
        // The only side effect is changing the process umask, which is what we want.
        let old_umask = unsafe { libc::umask(new_umask) };
        UmaskGuard { old_umask }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // Safety: umask is a simple syscall. We're restoring to a previously valid state.
        unsafe { libc::umask(self.old_umask) };
    }
}

const COMMAND_LIMIT: usize = 512;
const DATA_LINE_LIMIT: usize = 1000; // RFC 5321, including CRLF, excluding transparency dot.

struct SocketCleanup {
    path: std::path::PathBuf,
    device: u64,
    inode: u64,
}

impl SocketCleanup {
    fn new(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path)?;
        Ok(Self {
            path: path.into(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Grace period for in-flight message deliveries during graceful shutdown.
/// After SIGINT/SIGTERM, the server waits this long for active sessions to
/// complete before forcibly terminating remaining tasks.
const SHUTDOWN_GRACE_SECONDS: u64 = 90;

pub async fn serve(path: &Path) -> Result<()> {
    let config = Arc::new(Config::load(path)?);
    config.validate()?;
    let tcp = TcpListener::bind(&config.server.lmtp_listen).await?;
    // Set restrictive umask (0o177) before creating the Unix socket to ensure it's
    // created with 0o600 permissions from the start, preventing TOCTOU race conditions
    // where another local user could connect between socket creation and chmod.
    let unix = {
        let _umask_guard = UmaskGuard::new(0o177);
        config
            .server
            .lmtp_unix_socket
            .as_ref()
            .map(UnixListener::bind)
            .transpose()?
    };
    let _cleanup = config
        .server
        .lmtp_unix_socket
        .as_ref()
        .map(|path| SocketCleanup::new(path))
        .transpose()?;
    let slots = Arc::new(Semaphore::new(config.server.max_connections));
    let rate = Arc::new(RateLimiter::new(config.server.max_connections_per_second));
    let allowed_uids: Option<Arc<Vec<u32>>> = config
        .server
        .lmtp_unix_allowed_uids
        .as_ref()
        .map(|v| Arc::new(v.clone()));
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            signal = tokio::signal::ctrl_c() => { signal?; break; }
            result = tcp.accept() => {
                let (stream, _) = result?;
                if !rate.allow() {
                    tracing::warn!("TCP connection rate limit reached; dropping connection");
                    continue;
                }
                if let Ok(permit) = slots.clone().try_acquire_owned() {
                    let config = config.clone();
                    tasks.spawn(async move { let _permit = permit; run(stream, config).await; });
                }
            }
            result = async { match &unix { Some(listener) => listener.accept().await, None => std::future::pending().await } } => {
                let (stream, _) = result?;
                if !rate.allow() {
                    tracing::warn!("Unix socket connection rate limit reached; dropping connection");
                    continue;
                }
                // Verify peer UID before admitting the connection.
                let uids_ref = allowed_uids.as_ref().map(|v| v.as_slice());
                if !unix_peer_allowed(&stream, uids_ref) {
                    tracing::warn!("Unix socket connection from unauthorized peer UID; dropping");
                    continue;
                }
                if let Ok(permit) = slots.clone().try_acquire_owned() {
                    let config = config.clone();
                    tasks.spawn(async move { let _permit = permit; run(stream, config).await; });
                }
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(error) = result { tracing::error!(%error, "LMTP task panicked"); }
            }
        }
    }
    drop(tcp);
    drop(unix);
    // Give in-flight deliveries a bounded opportunity to complete.
    let grace = Duration::from_secs(SHUTDOWN_GRACE_SECONDS);
    if timeout(grace, async { while tasks.join_next().await.is_some() {} })
        .await
        .is_err()
    {
        tasks.abort_all();
    }
    Ok(())
}

async fn run<S: AsyncRead + AsyncWrite + Unpin>(stream: S, config: Arc<Config>) {
    let delivery_config = config.clone();
    let result = session(stream, &config, move |address, data| {
        let config = delivery_config.clone();
        async move { deliver(config, address, data).await }
    })
    .await;
    if let Err(error) = result {
        tracing::warn!(%error, "LMTP connection ended");
    }
}

async fn deliver(config: Arc<Config>, address: String, data: Arc<Vec<u8>>) -> &'static str {
    let Some(list) = config.list(&address).cloned() else {
        return "550 5.1.1 Unknown list\r\n";
    };
    let process_list = list.clone();
    // Key loading and public-key operations must not block a Tokio worker.
    let processed =
        tokio::task::spawn_blocking(move || crate::mime::pgpmime::prepare(&data, &process_list))
            .await;
    let outbound = match processed {
        Ok(Ok(outbound)) => outbound,
        Ok(Err(error)) => {
            tracing::warn!(%error, "list processing failed");
            return processing_status(&error);
        }
        Err(error) => {
            tracing::error!(%error, "list processing task failed");
            return "451 4.3.0 Processing unavailable\r\n";
        }
    };
    match crate::transport::smtp::send(&config.smtp, &outbound.message, &list, &outbound.recipients)
        .await
    {
        Ok(()) => "250 2.0.0 Accepted\r\n",
        Err(error) => {
            tracing::warn!(%error, "subscriber relay failed");
            "451 4.3.0 Relay unavailable\r\n"
        }
    }
}

fn processing_status(error: &anyhow::Error) -> &'static str {
    if matches!(
        error.downcast_ref::<PolicyViolation>(),
        Some(PolicyViolation::EncryptionRequired)
    ) {
        "550 5.7.1 Encrypted messages only\r\n"
    } else if error.downcast_ref::<MimeError>().is_some()
        || matches!(
            error.downcast_ref::<CryptoError>(),
            Some(CryptoError::UnsupportedPacketStructure | CryptoError::Parse(_))
        )
    {
        "550 5.6.0 Invalid encrypted message\r\n"
    } else {
        // Unknown key IDs may mean an operator needs to restore a rotated key.
        "451 4.3.0 Processing unavailable\r\n"
    }
}

async fn bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf().await?;
        if buffer.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "incomplete line",
                ))
            };
        }
        let count = buffer
            .iter()
            .position(|b| *b == b'\n')
            .map_or(buffer.len(), |p| p + 1);
        if count > limit.saturating_sub(line.len()) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        line.extend_from_slice(&buffer[..count]);
        reader.consume(count);
        if line.last() == Some(&b'\n') {
            if !line.ends_with(b"\r\n") {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "CRLF required"));
            }
            return Ok(Some(line));
        }
    }
}

async fn reply<W: AsyncWrite + Unpin>(writer: &mut W, message: &str, idle: Duration) -> Result<()> {
    timeout(idle, writer.write_all(message.as_bytes()))
        .await
        .context("LMTP write timeout")??;
    Ok(())
}

fn path(command: &str, prefix: &str, empty_allowed: bool) -> Option<String> {
    let value = command.get(prefix.len()..)?.trim();
    let address = value.strip_prefix('<')?.strip_suffix('>')?;
    if address.is_empty() && empty_allowed {
        return Some(String::new());
    }
    address.parse::<lettre::Address>().ok()?;
    Some(address.to_string())
}

async fn session<S, F, Fut>(stream: S, config: &Config, mut deliver: F) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(String, Arc<Vec<u8>>) -> Fut,
    Fut: Future<Output = &'static str>,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let idle = Duration::from_secs(config.server.connection_timeout_seconds);
    reply(&mut write, "220 postcrypt LMTP ready\r\n", idle).await?;
    let mut greeted = false;
    let mut mail = false;
    let mut recipients: Vec<String> = Vec::new();
    loop {
        let line = match timeout(idle, bounded_line(&mut reader, COMMAND_LIMIT)).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => return Ok(()),
            Ok(Err(_)) => {
                reply(&mut write, "500 5.5.2 Invalid command line\r\n", idle).await?;
                return Ok(());
            }
            Err(_) => {
                reply(&mut write, "421 4.4.2 Idle timeout\r\n", idle).await?;
                return Ok(());
            }
        };
        let Ok(command) = std::str::from_utf8(&line[..line.len() - 2]) else {
            reply(&mut write, "500 5.5.2 Invalid command\r\n", idle).await?;
            continue;
        };
        let upper = command.to_ascii_uppercase();
        let status = if upper.starts_with("LHLO ")
            && command.len() > 5
            && command[5..].len() <= 255
            && command[5..].bytes().all(|b| b.is_ascii_graphic())
        {
            greeted = true;
            mail = false;
            recipients.clear();
            reply(&mut write, &format!("250-postcrypt\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SIZE {}\r\n250 ENHANCEDSTATUSCODES\r\n", config.server.max_message_size), idle).await?;
            continue;
        } else if upper == "QUIT" {
            reply(&mut write, "221 2.0.0 Bye\r\n", idle).await?;
            return Ok(());
        } else if upper == "NOOP" {
            "250 2.0.0 OK\r\n"
        } else if upper == "RSET" {
            mail = false;
            recipients.clear();
            "250 2.0.0 OK\r\n"
        } else if upper.starts_with("MAIL FROM:") {
            if !greeted || mail {
                "503 5.5.1 Bad command sequence\r\n"
            } else if mail_path(command).is_none() {
                "501 5.5.4 Invalid reverse path or parameters\r\n"
            } else {
                mail = true;
                recipients.clear();
                "250 2.1.0 OK\r\n"
            }
        } else if upper.starts_with("RCPT TO:") {
            if !mail {
                "503 5.5.1 MAIL required\r\n"
            } else if let Some(address) = path(command, "RCPT TO:", false) {
                if config.list(&address).is_none() {
                    "550 5.1.1 Unknown list\r\n"
                } else if recipients.len() >= config.server.max_recipients {
                    "452 4.5.3 Too many recipients\r\n"
                } else {
                    recipients.push(address);
                    "250 2.1.5 OK\r\n"
                }
            } else {
                "501 5.5.4 Invalid recipient\r\n"
            }
        } else if upper == "DATA" {
            if !mail || recipients.is_empty() {
                "503 5.5.1 Accepted recipient required\r\n"
            } else {
                reply(&mut write, "354 End with <CRLF>.<CRLF>\r\n", idle).await?;
                let mut data = Vec::new();
                let mut oversized = false;
                // An absolute DATA deadline also bounds clients that drip-feed lines.
                let read_data = async {
                    loop {
                        let Some(line) = bounded_line(&mut reader, DATA_LINE_LIMIT + 1).await?
                        else {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "DATA disconnected",
                            ));
                        };
                        if line == b".\r\n" {
                            return Ok(());
                        }
                        let line = if line.starts_with(b".") {
                            &line[1..]
                        } else {
                            &line[..]
                        };
                        if line.len() > DATA_LINE_LIMIT {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "DATA line too long",
                            ));
                        }
                        if line.len() > config.server.max_message_size.saturating_sub(data.len()) {
                            oversized = true;
                        }
                        if !oversized {
                            data.extend_from_slice(line);
                        }
                    }
                };
                match timeout(idle, read_data).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                    _ => {
                        reply(&mut write, "421 4.4.2 DATA failed or timed out\r\n", idle).await?;
                        return Ok(());
                    }
                }
                let data = Arc::new(data);
                let mut delivered = std::collections::HashMap::new();
                for address in recipients.drain(..) {
                    let status = if oversized {
                        "552 5.3.4 Message too large\r\n"
                    } else if let Some(status) = delivered.get(&address) {
                        *status
                    } else {
                        let status = deliver(address.clone(), data.clone()).await;
                        delivered.insert(address, status);
                        status
                    };
                    reply(&mut write, status, idle).await?;
                }
                mail = false;
                continue;
            }
        } else {
            "502 5.5.2 Command not implemented\r\n"
        };
        reply(&mut write, status, idle).await?;
    }
}

fn mail_path(command: &str) -> Option<String> {
    let end = command.find('>')?;
    let address = path(&command[..=end], "MAIL FROM:", true)?;
    let mut size = false;
    let mut body = false;
    for parameter in command[end + 1..].split_ascii_whitespace() {
        let p = parameter.to_ascii_uppercase();
        if let Some(value) = p.strip_prefix("SIZE=") {
            if size || value.parse::<usize>().is_err() {
                return None;
            }
            size = true;
        } else if matches!(p.as_str(), "BODY=8BITMIME" | "BODY=7BIT") {
            if body {
                return None;
            }
            body = true;
        } else {
            return None;
        }
    }
    Some(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ListConfig, ServerConfig, SmtpConfig};
    use std::sync::Mutex;

    fn config(limit: usize) -> Config {
        Config {
            server: ServerConfig {
                lmtp_listen: "127.0.0.1:0".into(),
                lmtp_unix_socket: None,
                lmtp_unix_allowed_uids: None,
                max_message_size: limit,
                connection_timeout_seconds: 1,
                max_connections: 4,
                max_recipients: 3,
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
            lists: ["a@example.com", "b@example.com"]
                .into_iter()
                .map(|address| ListConfig {
                    address: address.into(),
                    display_name: "Test".into(),
                    list_id: address.replace('@', "."),
                    private_key_path: "unused".into(),
                    passphrase_env: None,
                    subscribers_dir: "unused".into(),
                    reject_unencrypted: true,
                })
                .collect(),
        }
    }

    type Deliveries = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    async fn transcript(input: &[u8], limit: usize) -> (String, Deliveries) {
        let (mut client, server) = tokio::io::duplex(16384);
        let deliveries: Deliveries = Arc::new(Mutex::new(Vec::new()));
        let recorded = deliveries.clone();
        let task = tokio::spawn(async move {
            session(server, &config(limit), move |address, data| {
                recorded
                    .lock()
                    .unwrap()
                    .push((address.clone(), data.to_vec()));
                async move {
                    if address == "a@example.com" {
                        "250 2.0.0 Accepted\r\n"
                    } else {
                        "451 4.3.0 Relay unavailable\r\n"
                    }
                }
            })
            .await
            .unwrap();
        });
        client.write_all(input).await.unwrap();
        client.shutdown().await.unwrap();
        let mut output = Vec::new();
        timeout(
            Duration::from_secs(3),
            tokio::io::AsyncReadExt::read_to_end(&mut client, &mut output),
        )
        .await
        .unwrap()
        .unwrap();
        task.await.unwrap();
        (String::from_utf8(output).unwrap(), deliveries)
    }

    #[tokio::test]
    async fn delivers_each_recipient_and_removes_dot_stuffing() {
        let (response, deliveries) = transcript(b"LHLO test\r\nMAIL FROM:<> SIZE=20 BODY=8BITMIME\r\nRCPT TO:<a@example.com>\r\nRCPT TO:<unknown@example.com>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n..hello\r\n.\r\nDATA\r\nQUIT\r\n", 100).await;
        assert!(response.contains("550 5.1.1 Unknown list"));
        assert!(response.contains("250 2.0.0 Accepted\r\n451 4.3.0 Relay unavailable"));
        assert!(response.contains("503 5.5.1 Accepted recipient required"));
        let deliveries = deliveries.lock().unwrap();
        assert_eq!(deliveries.len(), 2);
        assert_eq!(
            deliveries[0],
            ("a@example.com".into(), b".hello\r\n".to_vec())
        );
        assert_eq!(deliveries[1].1, deliveries[0].1);
    }

    #[tokio::test]
    async fn disconnected_data_does_not_deliver_or_spin() {
        let (response, deliveries) = transcript(
            b"LHLO test\r\nMAIL FROM:<>\r\nRCPT TO:<a@example.com>\r\nDATA\r\nunfinished\r\n",
            100,
        )
        .await;
        assert!(response.contains("354"));
        assert!(deliveries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn oversized_data_is_drained_and_transaction_resets() {
        let (response, deliveries) = transcript(b"LHLO test\r\nMAIL FROM:<>\r\nRCPT TO:<a@example.com>\r\nDATA\r\n1234567890\r\n.\r\nNOOP\r\nQUIT\r\n", 5).await;
        assert!(response.contains("552 5.3.4 Message too large\r\n250 2.0.0 OK"));
        assert!(deliveries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn requires_greeting_and_mail_and_accepts_binary_data() {
        let (response, deliveries) = transcript(b"MAIL FROM:<>\r\nRCPT TO:<a@example.com>\r\nDATA\r\nLHLO test\r\nMAIL FROM:<>\r\nRCPT TO:<a@example.com>\r\nDATA\r\n\xff\xfe\r\n.\r\nQUIT\r\n", 100).await;
        assert_eq!(response.matches("503 ").count(), 3);
        assert_eq!(deliveries.lock().unwrap()[0].1, b"\xff\xfe\r\n");
    }

    #[tokio::test]
    async fn bounds_command_lines() {
        let mut input = vec![b'A'; 513];
        input.extend(b"\r\n");
        let (response, deliveries) = transcript(&input, 100).await;
        assert!(response.contains("500 5.5.2"));
        assert!(deliveries.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn idle_connection_times_out() {
        let (mut client, server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            session(server, &config(100), |_, _| async {
                panic!("unexpected delivery")
            })
            .await
            .unwrap();
        });
        let mut output = String::new();
        timeout(
            Duration::from_secs(3),
            tokio::io::AsyncReadExt::read_to_string(&mut client, &mut output),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(output.contains("421 4.4.2"));
        task.await.unwrap();
    }

    #[test]
    fn transient_processing_errors_are_not_bounced() {
        assert!(processing_status(&anyhow::anyhow!("key file unavailable")).starts_with("451"));
        assert!(processing_status(&CryptoError::NoValidSubscribers.into()).starts_with("451"));
        assert!(
            processing_status(&PolicyViolation::EncryptionRequired.into()).starts_with("550 5.7.1")
        );
        assert!(processing_status(&MimeError::InvalidArmor.into()).starts_with("550 5.6.0"));
    }
}
