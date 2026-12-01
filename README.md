# postcrypt

`postcrypt` is an OpenPGP mailing-list gateway that unwraps only the symmetric
session key from an incoming PGP/MIME message. It creates recipient PKESK
packets for subscribers and forwards the original encrypted data packet without
decrypting the message body.

The initial compatibility profile accepts RFC 3156 PGP/MIME with ASCII-armored
OpenPGP, PKESK v3, and SEIPD. It deliberately rejects plaintext, SKESK, literal
top-level messages, and unsupported packet structures.

## Commands

```text
postcrypt check --config config.toml
postcrypt pipe --config config.toml --list team@example.com --stdout < message.eml
postcrypt pipe --config config.toml --list team@example.com < message.eml
postcrypt serve --config config.toml
```

Private keys must not be group- or world-accessible or symlinks. Passphrases are read from
the configured environment variable and are never logged.

## Security boundary

The forwarding path never invokes an OpenPGP plaintext decryptor. It parses
recipient packets, unwraps the session key, generates replacement PKESKs, and
copies the encrypted SEIPD packet bytes unchanged. Subscriber clients decrypt
and verify the original signed content.

Run `cargo test` and `cargo clippy --all-targets -- -D warnings` before deployment.

## Development status and verification

This is a development implementation, not yet ready for production deployment.
Automated crypto, MIME, header, configuration, and transport tests run in CI.
GnuPG interoperability is tested separately. Real desktop-mail-client testing,
an independent security review, and a deployment trial are still needed.

`tests/integration_rewrap.rs` generates a list key, three subscriber certificates,
and an outsider certificate without invoking GnuPG. It signs and encrypts a
multi-paragraph MIME body, forwards it through the PGP/MIME pipeline, compares the
complete SEIPD wire bytes, and verifies each subscriber's plaintext and the
original signature. It also checks that the list and outsider cannot decrypt.
Only test code uses a body decryptor; the production forwarding path does not.

The framing reader supports old and new definite-length packet headers and
partial-body SEIPD framing. The accepted structure is one or more v3 PKESKs
followed by exactly one v1 SEIPD packet, with AES-128, AES-192, or AES-256.
Trailing packets, SKESKs, unencrypted packets, and unsupported versions are rejected.

Holding the session key gives the process the capability to decrypt the body.
The implementation avoids doing so, which reduces accidental plaintext exposure;
it does not prevent a compromised forwarding server from decrypting messages.
Payload integrity and signatures are verified by subscriber clients.

Sequoia OpenPGP requires 2.5 or later, including the CVE-2025-67897 fix
(first released in 2.1.0) and the November 2026 security fixes. Builds use the
OpenSSL backend to avoid known vulnerable RustCrypto dependencies. Install the
OpenSSL development headers, libclang, and pkg-config to build (on Debian/Ubuntu:
`apt-get install libssl-dev pkg-config clang`). Keep the system OpenSSL library updated
alongside the application; Cargo advisory scans cover Rust packages only.

CI audits `Cargo.lock` against RustSec on pushes, pull requests, and daily, so
newly disclosed advisories are checked even without source changes. Run
`cargo install cargo-audit --locked` and `cargo audit --file Cargo.lock --deny warnings` locally before
deployment. Dependabot proposes daily Cargo updates and weekly GitHub Actions
updates. Review and merge passing security updates promptly; a clean advisory
scan does not establish the absence of undisclosed vulnerabilities.

## Transport behavior

LMTP supports TCP and an optional Unix socket simultaneously. Keep the TCP
listener on loopback or behind an access-controlled network; LMTP has no client
authentication. Unknown lists are rejected at RCPT time. Each accepted list gets
its own processing and relay result after DATA. Key/configuration failures and
relay failures receive temporary errors, while plaintext and invalid encrypted
messages receive permanent errors.

Message size, command/data line length, recipient count, active sessions, and
input deadlines are bounded. DATA is byte-oriented and SMTP dot stuffing is
removed. The configured connection timeout is also an absolute DATA-read deadline.
Ctrl-C stops listeners and allows in-flight sessions up to 90 seconds to finish.
Unix sockets are created with mode 0600; an existing socket path is never removed
at startup. A socket created by this process is removed at shutdown only if its
device and inode still match. A stale socket after a crash needs operator cleanup.

`smtp.starttls = true` requires STARTTLS with certificate verification; it does
not silently downgrade. SMTP authentication requires STARTTLS. With
`starttls = false`, the relay connection is plaintext, intended for a trusted local
MTA. Outbound operations have a 30-second timeout and a 60-second total deadline.

There is no durable delivery journal. An SMTP acceptance followed by a connection
failure before the LMTP acknowledgement can cause duplicates on retry. Configure
the upstream MTA as the durable queue. Outbound mail uses the null reverse path
to avoid bounce loops. An `X-Postcrypt-Processed` header prevents forwarding a
message through this gateway twice; configured lists cannot be subscribers.

## Subscriber configuration

Each list's `subscribers_dir` must contain `subscribers.toml`, following
[`subscribers.example.toml`](subscribers.example.toml). Each entry explicitly
maps an SMTP address to a certificate filename and full primary fingerprint.
Obtain and verify fingerprints through a trusted channel. Certificate User IDs
are never used as delivery destinations. Certificate filenames must stay within
that directory and cannot be symlinks.

This replaces the original automatic directory scan: adding a certificate alone
does not authorize delivery. Pin it in the manifest as well. The crypto and SMTP
steps share one validated recipient snapshot per message. Invalid fingerprints,
missing files, and malformed manifests fail closed; expired or revoked encryption
keys are skipped during forwarding, while `check` reports them as errors. Delivery
fails if no usable subscribers remain. Changes are picked up for the next message;
replace manifests and certificates atomically to avoid transient failures.

`postcrypt check` validates list address uniqueness, safe header configuration,
private-key permissions, passphrase unlocking, usable secret encryption keys,
pinned subscriber certificates, and SMTP secret availability. It does not connect
to the SMTP server. Pipe exit codes are 0 (success), 67 (unknown list),
69 (rejected message), and 75 (temporary/configuration/relay failure).

## Interoperability testing

Normal tests use only Sequoia. To run the GnuPG test:

```sh
cargo test --test integration_rewrap -- --ignored
```

The test imports generated certificates into an isolated temporary GnuPG home.
It tests GnuPG signing/encryption followed by rewrapping and Sequoia verification,
then Sequoia signing/encryption followed by rewrapping and GnuPG verification.
The latter deletes the list and sender secret keys before decrypting as Bob.
Both directions compare complete SEIPD bytes. Tested locally with GnuPG 2.4.9.
CI runs the same test with Ubuntu's GnuPG version.

GnuPG interoperability does not demonstrate Thunderbird, Outlook, Apple Mail,
or protected-header rendering compatibility. Before deployment, send signed
PGP/MIME fixtures through the target MTA and inspect decryption, signature status,
Reply-To, threading, and protected headers in the mail clients you support.

## Production deployment

### System requirements

- **File descriptors**: Set `ulimit -n` to at least `max_connections * 2 + 100`
- **Memory**: ~10 MB base + ~1 MB per active connection (depends on message size)
- **CPU**: One core sufficient for ~100 messages/second; multi-core improves concurrency

### Configuration checklist

- [ ] Private keys have 0o600 permissions (owner read/write only)
- [ ] Unix socket directory has restricted permissions (0o700 or 0o750)
- [ ] `lmtp_unix_allowed_uids` configured if MTA runs as different user
- [ ] `max_connections_per_second` tuned for your message throughput
- [ ] Environment variables injected via systemd `LoadCredential` or wrapper script
- [ ] Subscriber manifests replaced atomically (`mv temp.toml subscribers.toml`)

### Logging configuration

Recommended `RUST_LOG` values:

```bash
# Development
RUST_LOG=postcrypt=debug

# Production (normal)
RUST_LOG=postcrypt=info,postcrypt::transport=warn

# Production (quiet, errors only)
RUST_LOG=postcrypt=error
```

Configure log rotation for syslog or journald integration. Fingerprints are
redacted in logs (last 8 hex digits only) to avoid leaking subscriber lists.

### Monitoring metrics

Track these operational signals:

- **Connection rate limit hits**: `tracing::warn` when rate exceeded
- **Unauthorized Unix socket connections**: `tracing::warn` when UID rejected
- **Subscriber skip warnings**: expired/revoked certificates still in manifest
- **Policy violations**: `tracing::warn` when unencrypted messages arrive
- **SMTP relay failures**: temporary vs permanent errors (exit codes 75 vs 69)

### Backup procedures

**Critical data**:
- Private keys (`private_key_path` in config) — back up offline, encrypted
- Subscriber manifests (`subscribers.toml`) — version control recommended
- Configuration file — include in infrastructure-as-code repo

**Not critical**:
- Subscriber certificates (can be re-fetched from keyservers or senders)
- Server state (stateless; no persistent queue or database)

### Exit codes (Postfix conventions)

| Code | Meaning | Action |
|------|---------|--------|
| 0 | Success | Message delivered to all recipients |
| 67 | Unknown list address | Permanent bounce (5xx) |
| 69 | Rejected message | Permanent bounce (policy violation, bad crypto) |
| 75 | Temporary failure | Retry later (config error, SMTP relay down) |

### Security considerations

- **Environment variables**: Passphrases and SMTP passwords cannot be fully
  scrubbed from `/proc/[pid]/environ` after reading. Use short-lived injection
  (systemd `LoadCredential`, wrapper script) instead of persistent shell variables.
- **Session key exposure**: The session key is held in memory only during PKESK
  generation (~microseconds). Consider memory encryption (dmcrypt, encrypted swap)
  for defense-in-depth on multi-tenant systems.
- **Rate limiting**: Default 50 conn/sec prevents basic DoS but may need tuning
  for high-volume lists. Monitor connection drops in logs.
- **Subscriber certificates**: Expired/revoked certificates are skipped with
  warnings. Run `postcrypt check` regularly to detect stale manifests.
