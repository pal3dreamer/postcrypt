use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("unsupported OpenPGP packet structure")]
    UnsupportedPacketStructure,
    #[error("no matching list encryption key found")]
    NoMatchingListKey,
    #[error("no valid subscriber encryption keys found")]
    NoValidSubscribers,
    #[error("OpenPGP parse failure: {0}")]
    Parse(String),
    #[error("OpenPGP serialization failure: {0}")]
    Serialize(String),
    #[error("key policy validation failed: {0}")]
    KeyPolicy(String),
}

#[derive(Debug, Error)]
#[allow(clippy::enum_variant_names)]
pub enum MimeError {
    #[error("invalid RFC 3156 multipart/encrypted message")]
    InvalidMultipartEncrypted,
    #[error("invalid OpenPGP armor")]
    InvalidArmor,
    #[error("invalid email headers: {0}")]
    #[allow(dead_code)]
    InvalidHeaders(String),
}

#[derive(Debug, Error)]
pub enum PolicyViolation {
    #[error("encrypted messages only")]
    EncryptionRequired,
    #[error("message exceeds configured size limit")]
    #[allow(dead_code)]
    MessageTooLarge,
    #[error("unknown list address")]
    #[allow(dead_code)]
    UnknownList,
}

#[derive(Debug, Error)]
#[allow(dead_code)]
pub enum RelayError {
    #[error("temporary relay failure: {0}")]
    Temporary(String),
    #[error("permanent relay failure: {0}")]
    Permanent(String),
}
