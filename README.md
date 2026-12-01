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

Private keys must not be group- or world-writable. Passphrases are read from
the configured environment variable and are never logged.

## Security boundary

The forwarding path never invokes an OpenPGP plaintext decryptor. It parses
recipient packets, unwraps the session key, generates replacement PKESKs, and
copies the encrypted SEIPD packet bytes unchanged. Subscriber clients decrypt
and verify the original signed content.

Run `cargo test` and `cargo clippy --all-targets -- -D warnings` before deployment.

## Development status and verification

This is a development implementation, not yet ready for production deployment.
Subscriber address mapping, header processing, stronger configuration validation,
and mail-client interoperability still need further work.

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

The requested Sequoia 1.x RustCrypto backend requires explicit experimental and
variable-time cryptography feature opt-ins. Review this backend choice before
deploying a network-facing service.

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
the upstream MTA as the durable queue. Subscriber mappings are still read from
certificate User IDs and will be replaced in the next phase.
