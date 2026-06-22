//! CTR (Counter) mode for SuperCypher-512.
//!
//! CTR mode turns the block cipher into a stream cipher by encrypting
//! successive counter values and XORing the resulting keystream with
//! the plaintext/ciphertext.
//!
//! ## Design
//!
//! - 256-bit counter: 128-bit nonce || 128-bit block counter
//! - Counter starts at 0 and increments for each block
//! - Encrypt and decrypt are identical operations (keystream XOR)
//! - Supports partial blocks (keystream truncated to plaintext length)
//!
//! ## Security
//!
//! - Nonce MUST be unique per key (catastrophic failure on reuse)
//! - Maximum safe data: 2^128 blocks * 32 bytes = effectively unlimited
//! - No authentication: use GCM mode when authentication is needed

use crate::core::cipher::{SuperCypher512, BLOCK_SIZE, KEY_SIZE};

/// CTR mode cipher using SuperCypher-512 as the underlying PRF.
pub struct CtrCipher {
    cipher: SuperCypher512,
}

impl CtrCipher {
    /// Create a new CTR cipher with a 512-bit key.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        CtrCipher {
            cipher: SuperCypher512::new(key),
        }
    }

    /// Encrypt data in place using CTR mode.
    ///
    /// The nonce is 16 bytes (128 bits). The counter is 16 bytes (128 bits),
    /// combined into a 32-byte (256-bit) counter block.
    ///
    /// Supports in-place encryption (plaintext is overwritten with ciphertext).
    pub fn encrypt(&self, nonce: &[u8; 16], data: &mut [u8]) {
        self.process(nonce, data);
    }

    /// Decrypt data in place using CTR mode.
    ///
    /// In CTR mode, decryption is identical to encryption.
    pub fn decrypt(&self, nonce: &[u8; 16], data: &mut [u8]) {
        self.process(nonce, data);
    }

    /// Process data with the keystream (encrypt or decrypt).
    fn process(&self, nonce: &[u8; 16], data: &mut [u8]) {
        let num_blocks = (data.len() + BLOCK_SIZE - 1) / BLOCK_SIZE;
        let mut counter_block = [0u8; BLOCK_SIZE];

        // First 16 bytes: nonce
        counter_block[..16].copy_from_slice(nonce);

        for block_idx in 0..num_blocks {
            // Set counter value (last 16 bytes, big-endian)
            let ctr = block_idx as u128;
            counter_block[16..].copy_from_slice(&ctr.to_be_bytes());

            // Encrypt the counter block to produce keystream
            let mut keystream = counter_block;
            self.cipher.encrypt_block(&mut keystream);

            // XOR keystream with data
            let start = block_idx * BLOCK_SIZE;
            let end = std::cmp::min(start + BLOCK_SIZE, data.len());
            for (i, byte) in data[start..end].iter_mut().enumerate() {
                *byte ^= keystream[i];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ctr_roundtrip() {
        let key = [0x42u8; 64];
        let ctr = CtrCipher::new(&key);
        let nonce = [0x01u8; 16];

        let plaintext = b"Hello, World! This is a test of SuperCypher-512 CTR mode.";
        let mut data = plaintext.to_vec();

        ctr.encrypt(&nonce, &mut data);
        // Ciphertext should differ from plaintext
        assert_ne!(&data[..plaintext.len()], plaintext);

        ctr.decrypt(&nonce, &mut data);
        assert_eq!(&data[..plaintext.len()], plaintext);
    }

    #[test]
    fn test_ctr_different_nonces() {
        let key = [0x42u8; 64];
        let ctr = CtrCipher::new(&key);
        let plaintext = [0x00u8; 64];

        let mut ct1 = plaintext;
        let mut ct2 = plaintext;

        ctr.encrypt(&[0x01u8; 16], &mut ct1);
        ctr.encrypt(&[0x02u8; 16], &mut ct2);

        assert_ne!(ct1, ct2, "Different nonces should produce different ciphertexts");
    }

    #[test]
    fn test_ctr_partial_block() {
        let key = [0x42u8; 64];
        let ctr = CtrCipher::new(&key);
        let nonce = [0x03u8; 16];

        // Data that's not a multiple of block size
        let plaintext = b"Short message";
        let mut data = plaintext.to_vec();

        ctr.encrypt(&nonce, &mut data);
        ctr.decrypt(&nonce, &mut data);

        assert_eq!(&data, plaintext);
    }

    #[test]
    fn test_ctr_empty() {
        let key = [0x42u8; 64];
        let ctr = CtrCipher::new(&key);
        let mut data = [];
        ctr.encrypt(&[0x01u8; 16], &mut data);
        // Should not panic
    }
}
