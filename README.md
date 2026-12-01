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
