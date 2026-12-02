//! Envelope crypto: ML-KEM-768 key encapsulation + ChaCha20-Poly1305 AEAD,
//! plus ML-DSA-65 signing and verification.
//!
//! An [`EncryptedEnvelope`] carries the ML-KEM ciphertext (which encapsulates
//! the AEAD key) and the ChaCha20-Poly1305 ciphertext of the message content.
//! Tampering with either field is rejected on decrypt.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use qudag_crypto::kem::{
    Ciphertext as KemCiphertext, PublicKey as KemPublicKey, SecretKey as KemSecretKey,
    SharedSecret,
};
use qudag_crypto::ml_kem::MlKem768;
use qudag_crypto::{MlDsaKeyPair, MlDsaPublicKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::{MessengerError, Result};

/// Encrypted message envelope with quantum-resistant cryptography.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    /// ML-KEM-768 ciphertext encapsulating the shared secret (1088 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// ChaCha20-Poly1305 ciphertext of the message content.
    pub encrypted_content: Vec<u8>,
    /// ChaCha20-Poly1305 nonce (12 bytes).
    pub nonce: [u8; 12],
}

/// Stateless envelope crypto operations.
pub struct MessengerCrypto;

impl MessengerCrypto {
    /// Encrypt `plaintext` for the recipient's ML-KEM public key.
    pub fn encrypt(recipient_kem_pk: &KemPublicKey, plaintext: &[u8]) -> Result<EncryptedEnvelope> {
        let (kem_ciphertext, shared_secret) = MlKem768::encapsulate(recipient_kem_pk)
            .map_err(|e| MessengerError::Crypto(format!("ML-KEM encapsulation failed: {e}")))?;
        let cipher = cipher_from_secret(&shared_secret)?;

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let encrypted_content = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|e| MessengerError::Crypto(format!("encryption failed: {e}")))?;

        Ok(EncryptedEnvelope {
            kem_ciphertext: kem_ciphertext.as_bytes().to_vec(),
            encrypted_content,
            nonce: nonce_bytes,
        })
    }

    /// Decrypt an envelope with the recipient's ML-KEM secret key.
    ///
    /// Fails on any tampering: a modified ML-KEM ciphertext decapsulates to a
    /// different shared secret (implicit rejection), and a modified payload
    /// fails the AEAD tag check.
    pub fn decrypt(envelope: &EncryptedEnvelope, kem_sk: &KemSecretKey) -> Result<Vec<u8>> {
        let kem_ciphertext = KemCiphertext::from_bytes(&envelope.kem_ciphertext)
            .map_err(|e| MessengerError::Crypto(format!("invalid KEM ciphertext: {e}")))?;
        let shared_secret = MlKem768::decapsulate(kem_sk, &kem_ciphertext)
            .map_err(|e| MessengerError::Crypto(format!("ML-KEM decapsulation failed: {e}")))?;
        let cipher = cipher_from_secret(&shared_secret)?;

        cipher
            .decrypt(Nonce::from_slice(&envelope.nonce), envelope.encrypted_content.as_ref())
            .map_err(|e| MessengerError::Crypto(format!("decryption failed: {e}")))
    }

    /// Sign `msg` with an ML-DSA keypair.
    pub fn sign(kp: &MlDsaKeyPair, msg: &[u8]) -> Result<Vec<u8>> {
        let mut rng = rand::thread_rng();
        kp.sign(msg, &mut rng)
            .map_err(|e| MessengerError::Crypto(format!("signing failed: {e}")))
    }

    /// Verify an ML-DSA signature.
    ///
    /// Returns `Ok(true)` for a valid signature and `Ok(false)` for an
    /// invalid one (wrong key or tampered message).
    pub fn verify(pk: &MlDsaPublicKey, msg: &[u8], sig: &[u8]) -> Result<bool> {
        pk.verify(msg, sig).map(|_| true).or(Ok(false))
    }
}

/// Build a ChaCha20-Poly1305 cipher from an ML-KEM shared secret.
fn cipher_from_secret(shared_secret: &SharedSecret) -> Result<ChaCha20Poly1305> {
    let key_bytes = shared_secret.as_bytes();
    if key_bytes.len() < 32 {
        return Err(MessengerError::Crypto(
            "shared secret too short for ChaCha20Poly1305".to_string(),
        ));
    }
    ChaCha20Poly1305::new_from_slice(&key_bytes[..32])
        .map_err(|e| MessengerError::Crypto(format!("failed to create cipher: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kem_keypair() -> (KemPublicKey, KemSecretKey) {
        MlKem768::keygen().expect("ML-KEM keygen")
    }

    #[test]
    fn envelope_encrypt_decrypt_roundtrip() {
        let (pk, sk) = test_kem_keypair();
        let plaintext = b"hello from alice";
        let envelope = MessengerCrypto::encrypt(&pk, plaintext).expect("encrypt");
        assert_eq!(envelope.kem_ciphertext.len(), MlKem768::CIPHERTEXT_SIZE);
        let decrypted = MessengerCrypto::decrypt(&envelope, &sk).expect("decrypt");
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_kem_ciphertext_rejected() {
        let (pk, sk) = test_kem_keypair();
        let mut envelope = MessengerCrypto::encrypt(&pk, b"secret").expect("encrypt");
        envelope.kem_ciphertext[0] ^= 0x01;
        assert!(MessengerCrypto::decrypt(&envelope, &sk).is_err());
    }

    #[test]
    fn tampered_content_rejected() {
        let (pk, sk) = test_kem_keypair();
        let mut envelope = MessengerCrypto::encrypt(&pk, b"secret").expect("encrypt");
        envelope.encrypted_content[0] ^= 0x01;
        assert!(MessengerCrypto::decrypt(&envelope, &sk).is_err());
    }

    #[test]
    fn wrong_kem_key_decrypt_fails() {
        let (pk, _sk) = test_kem_keypair();
        let (_other_pk, other_sk) = test_kem_keypair();
        let envelope = MessengerCrypto::encrypt(&pk, b"secret").expect("encrypt");
        assert!(MessengerCrypto::decrypt(&envelope, &other_sk).is_err());
    }

    #[test]
    fn envelope_bincode_roundtrip() {
        let (pk, sk) = test_kem_keypair();
        let envelope = MessengerCrypto::encrypt(&pk, b"via bincode").expect("encrypt");
        let bytes = bincode::serialize(&envelope).expect("serialize");
        let decoded: EncryptedEnvelope = bincode::deserialize(&bytes).expect("deserialize");
        let decrypted = MessengerCrypto::decrypt(&decoded, &sk).expect("decrypt");
        assert_eq!(decrypted, b"via bincode");
    }

    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = rand::thread_rng();
        let kp = MlDsaKeyPair::generate(&mut rng).expect("generate");
        let pk = kp.to_public_key().expect("public key");
        let msg = b"sign me";
        let sig = MessengerCrypto::sign(&kp, msg).expect("sign");
        assert_eq!(sig.len(), qudag_crypto::ml_dsa::ML_DSA_SIGNATURE_SIZE);
        assert!(MessengerCrypto::verify(&pk, msg, &sig).expect("verify"));
    }

    #[test]
    fn tampered_message_rejected() {
        let mut rng = rand::thread_rng();
        let kp = MlDsaKeyPair::generate(&mut rng).expect("generate");
        let pk = kp.to_public_key().expect("public key");
        let sig = MessengerCrypto::sign(&kp, b"original").expect("sign");
        assert!(!MessengerCrypto::verify(&pk, b"tampered", &sig).expect("verify"));
    }

    #[test]
    fn verify_wrong_key_rejected() {
        let mut rng = rand::thread_rng();
        let kp = MlDsaKeyPair::generate(&mut rng).expect("generate");
        let other = MlDsaKeyPair::generate(&mut rng).expect("generate");
        let other_pk = other.to_public_key().expect("public key");
        let sig = MessengerCrypto::sign(&kp, b"msg").expect("sign");
        assert!(!MessengerCrypto::verify(&other_pk, b"msg", &sig).expect("verify"));
    }
}
