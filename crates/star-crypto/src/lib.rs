//! Signing, verification and hashing helpers built on ed25519-dalek and
//! BLAKE3. Kept as a thin, narrowly-scoped wrapper: every place in the
//! codebase that touches raw key material goes through here, so this is
//! the one crate that needs extra scrutiny for correct, constant-time,
//! side-channel-aware use of the underlying crypto library.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use star_types::{Address, PublicKey, Signature};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid public key bytes")]
    InvalidPublicKey,
    #[error("signature verification failed")]
    VerificationFailed,
}

/// A validator/account keypair. Never derives `Debug`/`Clone` in a way that
/// would let the private key leak into logs.
pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    /// Generate a new keypair using the OS CSPRNG.
    pub fn generate() -> KeyPair {
        let signing_key = SigningKey::generate(&mut OsRng);
        KeyPair { signing_key }
    }

    /// Reconstruct a keypair from a 32-byte seed (e.g. loaded from an
    /// encrypted keystore). Callers are responsible for zeroizing the seed
    /// after use.
    pub fn from_seed(seed: &[u8; 32]) -> KeyPair {
        KeyPair {
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.signing_key.verifying_key().to_bytes())
    }

    pub fn address(&self) -> Address {
        Address::from_public_key(&self.public_key())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.signing_key.sign(message).to_bytes())
    }

    /// The raw 32-byte seed, for encrypted-keystore persistence. Callers
    /// must zeroize the returned bytes once written to the keystore.
    pub fn to_seed_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }
}

/// Verify `signature` over `message` under `public_key`.
pub fn verify(
    public_key: &PublicKey,
    message: &[u8],
    signature: &Signature,
) -> Result<(), CryptoError> {
    let verifying_key =
        VerifyingKey::from_bytes(&public_key.0).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = ed25519_dalek::Signature::from_bytes(&signature.0);
    verifying_key
        .verify(message, &sig)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub use star_types::Hash;

pub fn hash(bytes: &[u8]) -> Hash {
    Hash::digest(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let kp = KeyPair::generate();
        let msg = b"hello star";
        let sig = kp.sign(msg);
        verify(&kp.public_key(), msg, &sig).expect("signature should verify");
    }

    #[test]
    fn verify_rejects_tampered_message() {
        let kp = KeyPair::generate();
        let sig = kp.sign(b"original message");
        let result = verify(&kp.public_key(), b"tampered message", &sig);
        assert!(result.is_err());
    }

    #[test]
    fn verify_rejects_wrong_public_key() {
        let kp_a = KeyPair::generate();
        let kp_b = KeyPair::generate();
        let msg = b"hello star";
        let sig = kp_a.sign(msg);
        let result = verify(&kp_b.public_key(), msg, &sig);
        assert!(result.is_err());
    }

    #[test]
    fn verify_rejects_malformed_signature() {
        let kp = KeyPair::generate();
        let bad_sig = Signature([0xffu8; 64]);
        let result = verify(&kp.public_key(), b"hello star", &bad_sig);
        assert!(result.is_err());
    }

    #[test]
    fn address_is_deterministic_from_public_key() {
        let kp = KeyPair::generate();
        assert_eq!(kp.address(), Address::from_public_key(&kp.public_key()));
    }

    #[test]
    fn seed_round_trip_preserves_identity() {
        let kp = KeyPair::generate();
        let seed = kp.to_seed_bytes();
        let restored = KeyPair::from_seed(&seed);
        assert_eq!(kp.public_key(), restored.public_key());
    }
}
