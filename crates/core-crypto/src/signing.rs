//! Ed25519 signing and strict verification helpers backed by `ed25519-dalek` 3.0.
//!
//! Random seeds are drawn from `aws_lc_rs::rand::fill` (no `rand_core` feature needed)
//! and `SigningKey` is zeroized on drop by `ed25519-dalek`'s default `zeroize` feature.

use std::fmt;

use aws_lc_rs::rand;
use ed25519_dalek::{SECRET_KEY_LENGTH, Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::envelope::MasterKey;
use crate::error::CryptoError;

/// Redacted wrapper over an Ed25519 `SigningKey`.
pub struct IdentityKeyPair {
    inner: SigningKey,
}

impl IdentityKeyPair {
    /// Generate a fresh Ed25519 signing key from the OS/AWS-LC CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
        rand::fill(seed.as_mut()).map_err(|_| CryptoError::RandomFailed)?;
        Ok(Self {
            inner: SigningKey::from_bytes(&seed),
        })
    }

    /// Deterministically derive an Ed25519 signing key from `master` and `domain`.
    pub fn derive_from_master(master: &MasterKey, domain: &str) -> Result<Self, CryptoError> {
        let inner = master.with_derived_key(domain, SigningKey::from_bytes)?;
        Ok(Self { inner })
    }

    /// Produce an Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.inner.sign(message)
    }

    /// Return the public verification key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.verifying_key()
    }
}

impl fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("redacted", &true)
            .finish()
    }
}

/// Strictly verify an Ed25519 signature (rejects weak public keys).
pub fn verify_strict(
    verifying_key: &VerifyingKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    verifying_key
        .verify_strict(message, signature)
        .map_err(|_| CryptoError::InvalidSignature)
}
