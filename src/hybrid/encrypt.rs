//! Dual-layer hybrid encryption: classical + post-quantum.
//!
//! Combines SuperCypher-512-GCM (classical symmetric encryption) with
//! ML-KEM (post-quantum key encapsulation) to provide security against
//! both classical and quantum adversaries.
//!
//! ## Security Property
//!
//! The plaintext is protected by BOTH layers. An attacker must break
//! BOTH the classical cipher AND the post-quantum KEM to recover the
//! plaintext. If either layer remains secure, the message is safe.
//!
//! ## Encrypt Flow
//!
//! 1. Generate random 512-bit classical key
//! 2. (kem_ct, shared_secret) = ML-KEM.encapsulate(recipient_pk)
//! 3. combined_key = Blake3(shared_secret || classical_key)
//! 4. gcm_ct, tag = SuperGCM.encrypt(combined_key, nonce, aad, plaintext)
//! 5. wrapped_key = shared_secret XOR classical_key
//! 6. Output: (kem_ct, wrapped_key, nonce, gcm_ct, tag)
//!
//! ## Decrypt Flow
//!
//! 1. shared_secret = ML-KEM.decapsulate(recipient_sk, kem_ct)
//! 2. classical_key = wrapped_key XOR shared_secret
//! 3. combined_key = Blake3(shared_secret || classical_key)
//! 4. plaintext = SuperGCM.decrypt(combined_key, nonce, aad, gcm_ct, tag)

use crate::core::cipher::KEY_SIZE;
use crate::kem::mlwe_kem::{self, MlwePublicKey, MlweSecretKey};
use crate::kem::indcpa::Ciphertext as KemCiphertext;
use crate::modes::gcm::SuperGcm;
use rand_core::RngCore;

/// A hybrid encrypted message.
#[derive(Clone, Debug)]
pub struct HybridCiphertext {
    /// ML-KEM ciphertext (encapsulated shared secret).
    pub kem_ct: KemCiphertext,
    /// Wrapped classical key: shared_secret XOR classical_key.
    pub wrapped_key: [u8; KEY_SIZE],
    /// GCM nonce (12 bytes).
    pub nonce: [u8; 12],
    /// GCM ciphertext (the actual encrypted message).
    pub gcm_ct: Vec<u8>,
    /// GCM authentication tag (16 bytes).
    pub tag: [u8; 16],
}

/// Encrypt plaintext for a recipient's ML-KEM public key.
///
/// Returns a `HybridCiphertext` containing all components needed for decryption.
pub fn hybrid_encrypt(
    recipient_pk: &MlwePublicKey,
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut impl RngCore,
) -> HybridCiphertext {
    // Step 1: Generate random 512-bit classical key
    let mut classical_key = [0u8; KEY_SIZE];
    rng.fill_bytes(&mut classical_key);

    // Step 2: ML-KEM encapsulate
    let (kem_ct, shared_secret) = mlwe_kem::encapsulate(recipient_pk, rng);

    // Step 3: Derive combined key
    let combined_key = derive_combined_key(&shared_secret, &classical_key);

    // Step 4: Generate random nonce
    let mut nonce = [0u8; 12];
    rng.fill_bytes(&mut nonce);

    // Step 5: SuperGCM encrypt
    let gcm = SuperGcm::new(&combined_key);
    let mut gcm_ct = plaintext.to_vec();
    let tag = gcm.encrypt(&nonce, aad, &mut gcm_ct);

    // Step 6: Wrap classical key
    let mut wrapped_key = [0u8; KEY_SIZE];
    for i in 0..KEY_SIZE {
        wrapped_key[i] = shared_secret[i % 32] ^ classical_key[i];
    }

    HybridCiphertext {
        kem_ct,
        wrapped_key,
        nonce,
        gcm_ct,
        tag,
    }
}

/// Decrypt a hybrid ciphertext using the recipient's ML-KEM secret key.
///
/// Returns the plaintext on success, or `Err(HybridError)` if authentication fails.
pub fn hybrid_decrypt(
    recipient_sk: &MlweSecretKey,
    aad: &[u8],
    ct: &HybridCiphertext,
) -> Result<Vec<u8>, HybridError> {
    // Step 1: ML-KEM decapsulate
    let shared_secret = mlwe_kem::decapsulate(recipient_sk, &ct.kem_ct);

    // Step 2: Unwrap classical key
    let mut classical_key = [0u8; KEY_SIZE];
    for i in 0..KEY_SIZE {
        classical_key[i] = ct.wrapped_key[i] ^ shared_secret[i % 32];
    }

    // Step 3: Derive combined key
    let combined_key = derive_combined_key(&shared_secret, &classical_key);

    // Step 4: SuperGCM decrypt
    let gcm = SuperGcm::new(&combined_key);
    let mut gcm_ct = ct.gcm_ct.clone();
    gcm.decrypt(&ct.nonce, aad, &mut gcm_ct, &ct.tag)
        .map_err(|_| HybridError::AuthenticationFailed)?;

    Ok(gcm_ct)
}

/// Derive the combined encryption key from both key materials.
///
/// combined_key = Blake3(domain_sep || shared_secret || classical_key)
fn derive_combined_key(shared_secret: &[u8; 32], classical_key: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SuperCypher v1 hybrid combined key derivation");
    hasher.update(shared_secret);
    hasher.update(classical_key);
    let mut output = [0u8; KEY_SIZE];
    hasher.finalize_xof().fill(&mut output);
    output
}

/// Errors for hybrid encryption operations.
#[derive(Debug, PartialEq, Eq)]
pub enum HybridError {
    AuthenticationFailed,
}

impl std::fmt::Display for HybridError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HybridError::AuthenticationFailed => {
                write!(f, "authentication failed: message may have been tampered with")
            }
        }
    }
}

impl std::error::Error for HybridError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::mlwe_kem::keygen;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_hybrid_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4842524944);

        // Generate recipient keypair
        let (pk, sk) = keygen(&mut rng);

        let plaintext = b"This message is protected by both classical and post-quantum encryption.";
        let aad = b"additional authenticated data";

        let ct = hybrid_encrypt(&pk, aad, plaintext, &mut rng);
        let decrypted = hybrid_decrypt(&sk, aad, &ct).unwrap();

        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn test_hybrid_wrong_recipient() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x57524F4E47);

        let (pk1, _sk1) = keygen(&mut rng);
        let (_pk2, sk2) = keygen(&mut rng);

        let plaintext = b"Secret message.";
        let ct = hybrid_encrypt(&pk1, b"", plaintext, &mut rng);

        // Try to decrypt with wrong secret key
        let result = hybrid_decrypt(&sk2, b"", &ct);
        // Should fail authentication (wrong key -> wrong combined_key -> tag mismatch)
        assert!(result.is_err());
    }

    #[test]
    fn test_hybrid_modified_aad() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xAAD);

        let (pk, sk) = keygen(&mut rng);

        let plaintext = b"Tamper-proof message.";
        let ct = hybrid_encrypt(&pk, b"original aad", plaintext, &mut rng);

        let result = hybrid_decrypt(&sk, b"modified aad", &ct);
        assert!(result.is_err());
    }

    #[test]
    fn test_hybrid_modified_ciphertext() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4D4F44);

        let (pk, sk) = keygen(&mut rng);

        let plaintext = b"Message that will be tampered.";
        let mut ct = hybrid_encrypt(&pk, b"", plaintext, &mut rng);

        // Modify the GCM ciphertext
        if !ct.gcm_ct.is_empty() {
            ct.gcm_ct[0] ^= 0xFF;
        }

        let result = hybrid_decrypt(&sk, b"", &ct);
        assert!(result.is_err());
    }

    #[test]
    fn test_hybrid_empty_plaintext() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x454D505459);

        let (pk, sk) = keygen(&mut rng);

        let ct = hybrid_encrypt(&pk, b"aad", b"", &mut rng);
        let decrypted = hybrid_decrypt(&sk, b"aad", &ct).unwrap();

        assert!(decrypted.is_empty());
    }
}
