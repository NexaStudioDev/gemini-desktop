//! Key management, HKDF-SHA256 derivation, DPAPI envelopes, and Ed25519 signing (ADR-002/003).

pub mod envelope;
pub mod error;
pub mod kdf;
pub mod signing;

pub use envelope::{
    DOMAIN_DB_CHACHA20, ENVELOPE_MAGIC, ENVELOPE_VERSION, MAX_ENVELOPE_BYTES, MasterKey,
    PROTECTION_DPAPI_USER,
};
pub use error::CryptoError;
pub use kdf::{KEY_BYTES, SALT_BYTES, derive_key_into};
pub use signing::{IdentityKeyPair, verify_strict};

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand;
    use secrecy::ExposeSecret;

    #[test]
    fn master_key_dpapi_envelope_roundtrip_and_tamper_detection() {
        let key = MasterKey::generate().expect("generate master key");
        let dbg = format!("{key:?}");
        assert!(dbg.contains("redacted: true"));

        let sealed = key.seal_dpapi().expect("seal envelope");
        let reopened = MasterKey::open_dpapi(&sealed).expect("reopen envelope");

        let a = key
            .derive_key_page(DOMAIN_DB_CHACHA20)
            .expect("derive from original");
        let b = reopened
            .derive_key_page(DOMAIN_DB_CHACHA20)
            .expect("derive from reopened");
        assert_eq!(&a.as_slice()[..KEY_BYTES], &b.as_slice()[..KEY_BYTES]);

        let other = reopened
            .derive_secret_box("gemini-desktop/v1/other-purpose")
            .expect("derive secret box");
        assert_ne!(other.expose_secret(), &a.as_slice()[..KEY_BYTES]);

        // Tampering with the salt breaks DPAPI authentication because it is bound to entropy.
        let mut tampered_salt = sealed.clone();
        tampered_salt[10] ^= 0x01;
        assert!(MasterKey::open_dpapi(&tampered_salt).is_err());

        // Bad magic rejected before DPAPI call.
        let mut bad_magic = sealed;
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            MasterKey::open_dpapi(&bad_magic),
            Err(CryptoError::InvalidEnvelopeMagic)
        ));
    }

    #[test]
    fn load_or_create_persists_stable_master_key() {
        let mut id = [0u8; 8];
        rand::fill(&mut id).expect("random test id");
        let mut hex = String::with_capacity(16);
        for b in id {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        let dir = std::env::temp_dir().join(format!("gemini-desktop-core-crypto-{hex}"));
        let env_path = dir.join("master.keyenv");

        let first = MasterKey::load_or_create(&env_path).expect("create envelope");
        let second = MasterKey::load_or_create(&env_path).expect("reload envelope");

        let k1 = first.derive_key_page(DOMAIN_DB_CHACHA20).expect("derive 1");
        let k2 = second
            .derive_key_page(DOMAIN_DB_CHACHA20)
            .expect("derive 2");
        assert_eq!(&k1.as_slice()[..KEY_BYTES], &k2.as_slice()[..KEY_BYTES]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hkdf_domain_separation_is_unambiguous() {
        let master = [0x11u8; KEY_BYTES];
        let salt = [0x22u8; SALT_BYTES];
        let mut k1 = [0u8; KEY_BYTES];
        let mut k2 = [0u8; KEY_BYTES];

        derive_key_into(&master, &salt, "a/b", &mut k1).expect("k1");
        derive_key_into(&master, &salt, "a/bc", &mut k2).expect("k2");
        assert_ne!(k1, k2);
    }

    #[test]
    fn ed25519_sign_and_strict_verify() {
        let kp = IdentityKeyPair::generate().expect("generate ed25519 keypair");
        let msg = b"gemini-desktop update manifest v1";
        let sig = kp.sign(msg);
        let vk = kp.verifying_key();

        verify_strict(&vk, msg, &sig).expect("valid signature");
        assert!(matches!(
            verify_strict(&vk, b"tampered message", &sig),
            Err(CryptoError::InvalidSignature)
        ));
    }
}
