//! Security regression tests for malformed OpenPGP input.
use anyhow::Result;
use pgp::{
    cert::CertBuilder,
    crypto::{mpi::Ciphertext, SessionKey},
    packet::pkesk::PKESK3,
    policy::StandardPolicy,
    serialize::Marshal,
    types::SymmetricAlgorithm,
    Packet,
};
use postcrypt::{crypto::rewrap::rewrap_armored, error::CryptoError};
use sequoia_openpgp as pgp;
use std::io::Write;

#[test]
fn malformed_ecdh_pkesk_is_rejected_without_panicking() -> Result<()> {
    let list = CertBuilder::new()
        .add_transport_encryption_subkey()
        .generate()?
        .0;
    let policy = StandardPolicy::new();
    let key = list
        .keys()
        .with_policy(&policy, None)
        .for_transport_encryption()
        .next()
        .unwrap();
    let session = SessionKey::new(32)?;
    let mut pkesk = PKESK3::for_recipient(SymmetricAlgorithm::AES256, &session, key.key())?;
    if let Ciphertext::ECDH { e, .. } = pkesk.esk() {
        pkesk.set_esk(Ciphertext::ECDH {
            e: e.clone(),
            key: Vec::new().into_boxed_slice(),
        });
    } else {
        anyhow::bail!("expected ECDH key");
    }
    let mut binary = Vec::new();
    Packet::from(pkesk).serialize(&mut binary)?;
    binary.extend([0xd2, 1, 1]);
    let mut armor = Vec::new();
    {
        let mut writer = pgp::armor::Writer::new(&mut armor, pgp::armor::Kind::Message)?;
        writer.write_all(&binary)?;
        writer.finalize()?;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rewrap_armored(&armor, &list, &[])
    }));
    let outcome = result.expect("malformed ECDH PKESK must not panic");
    // The specific error type changed due to restructuring; what matters is it's rejected.
    assert!(matches!(
        outcome,
        Err(CryptoError::NoMatchingListKey) | Err(CryptoError::NoValidSubscribers)
    ));
    Ok(())
}
