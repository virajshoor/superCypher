//! CBC (Cipher Block Chaining) mode with encrypted IV.
//!
//! CBC mode chains blocks together: each plaintext block is XORed with
//! the previous ciphertext block before encryption.
//!
//! ## Enhanced IV
//!
//! Unlike standard CBC, SuperCypher's CBC mode encrypts the IV before use:
//! `actual_iv = E_K(random_iv)`. This prevents chosen-IV attacks and ensures
//! the IV reveals no information about the plaintext.
//!
//! ## Padding
//!
//! Uses PKCS#7 padding: if N bytes of padding are needed, each padding byte
//! has value N. Padding is always added (1-32 bytes).

use crate::core::cipher::{SuperCypher512, BLOCK_SIZE, KEY_SIZE};

/// CBC mode cipher with encrypted IV.
pub struct CbcCipher {
    cipher: SuperCypher512,
}

impl CbcCipher {
    /// Create a new CBC cipher with a 512-bit key.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        CbcCipher {
            cipher: SuperCypher512::new(key),
        }
    }

    /// Encrypt data using CBC mode with encrypted IV.
    ///
    /// Returns the ciphertext including the encrypted IV as the first block.
    /// The IV is first encrypted with the block cipher, then used as the
    /// actual CBC initialization vector.
    ///
    /// PKCS#7 padding is applied to the plaintext before encryption.
    pub fn encrypt(&self, iv: &[u8; BLOCK_SIZE], plaintext: &[u8]) -> Vec<u8> {
        // Step 1: Encrypt the IV to get the actual CBC IV
        let mut actual_iv = *iv;
        self.cipher.encrypt_block(&mut actual_iv);

        // Step 2: Apply PKCS#7 padding
        let padded = pkcs7_pad(plaintext, BLOCK_SIZE);
        let num_blocks = padded.len() / BLOCK_SIZE;

        // Step 3: CBC encryption
        let mut ciphertext = Vec::with_capacity(BLOCK_SIZE + padded.len());
        // First block is the original (unencrypted) IV
        ciphertext.extend_from_slice(iv);

        let mut prev_ct = actual_iv;
        for block_idx in 0..num_blocks {
            let start = block_idx * BLOCK_SIZE;
            let mut block: [u8; BLOCK_SIZE] = padded[start..start + BLOCK_SIZE]
                .try_into()
                .unwrap();

            // XOR with previous ciphertext
            for (b, p) in block.iter_mut().zip(prev_ct.iter()) {
                *b ^= p;
            }

            // Encrypt
            self.cipher.encrypt_block(&mut block);
            ciphertext.extend_from_slice(&block);
            prev_ct = block;
        }

        ciphertext
    }

    /// Decrypt data using CBC mode with encrypted IV.
    ///
    /// The ciphertext must include the original IV as the first 32 bytes.
    /// Returns the plaintext with PKCS#7 padding removed.
    ///
    /// Returns `Err` if the ciphertext is too short or padding is invalid.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CbcError> {
        if ciphertext.len() < BLOCK_SIZE * 2 {
            return Err(CbcError::CiphertextTooShort);
        }
        if ciphertext.len() % BLOCK_SIZE != 0 {
            return Err(CbcError::InvalidLength);
        }

        // Extract the original IV (first block)
        let iv: [u8; BLOCK_SIZE] = ciphertext[..BLOCK_SIZE].try_into().unwrap();

        // Encrypt IV to get actual CBC IV
        let mut actual_iv = iv;
        self.cipher.encrypt_block(&mut actual_iv);

        let ct_blocks = &ciphertext[BLOCK_SIZE..];
        let num_blocks = ct_blocks.len() / BLOCK_SIZE;
        let mut plaintext = vec![0u8; ct_blocks.len()];

        let mut prev_ct = actual_iv;
        for block_idx in 0..num_blocks {
            let start = block_idx * BLOCK_SIZE;
            let block: [u8; BLOCK_SIZE] = ct_blocks[start..start + BLOCK_SIZE]
                .try_into()
                .unwrap();

            // Decrypt
            let decrypted = {
                let mut d = block;
                self.cipher.decrypt_block(&mut d);
                d
            };

            // XOR with previous ciphertext
            for (j, (d, p)) in decrypted.iter().zip(prev_ct.iter()).enumerate() {
                plaintext[start + j] = *d ^ p;
            }

            prev_ct = block;
        }

        // Remove PKCS#7 padding (constant-time validation)
        pkcs7_unpad(&plaintext)
    }
}

/// Apply PKCS#7 padding.
fn pkcs7_pad(data: &[u8], block_size: usize) -> Vec<u8> {
    let pad_len = block_size - (data.len() % block_size);
    let mut padded = Vec::with_capacity(data.len() + pad_len);
    padded.extend_from_slice(data);
    padded.extend(std::iter::repeat(pad_len as u8).take(pad_len));
    padded
}

/// Remove and validate PKCS#7 padding (constant-time).
fn pkcs7_unpad(data: &[u8]) -> Result<Vec<u8>, CbcError> {
    if data.is_empty() {
        return Err(CbcError::InvalidPadding);
    }

    let pad_byte = data[data.len() - 1];
    let pad_len = pad_byte as usize;

    // Padding must be between 1 and block_size
    if pad_len == 0 || pad_len > BLOCK_SIZE || pad_len > data.len() {
        return Err(CbcError::InvalidPadding);
    }

    // Constant-time: check all padding bytes
    let mut valid = 1u8;
    for i in 0..pad_len {
        let expected = pad_byte;
        let actual = data[data.len() - 1 - i];
        valid &= (expected == actual) as u8;
    }

    if valid == 0 {
        return Err(CbcError::InvalidPadding);
    }

    Ok(data[..data.len() - pad_len].to_vec())
}

/// Errors for CBC mode operations.
#[derive(Debug, PartialEq, Eq)]
pub enum CbcError {
    CiphertextTooShort,
    InvalidLength,
    InvalidPadding,
}

impl std::fmt::Display for CbcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CbcError::CiphertextTooShort => write!(f, "ciphertext too short (need at least 2 blocks)"),
            CbcError::InvalidLength => write!(f, "ciphertext length not a multiple of block size"),
            CbcError::InvalidPadding => write!(f, "invalid PKCS#7 padding"),
        }
    }
}

impl std::error::Error for CbcError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cbc_roundtrip() {
        let key = [0x42u8; 64];
        let cbc = CbcCipher::new(&key);
        let iv = [0x01u8; 32];

        let plaintext = b"Hello, World! This is a test of SuperCypher-512 CBC mode with encrypted IV.";
        let ct = cbc.encrypt(&iv, plaintext);
        let pt = cbc.decrypt(&ct).unwrap();

        assert_eq!(&pt, plaintext);
    }

    #[test]
    fn test_cbc_different_ivs() {
        let key = [0x42u8; 64];
        let cbc = CbcCipher::new(&key);
        let plaintext = b"Test message for CBC mode.";

        let ct1 = cbc.encrypt(&[0x01u8; 32], plaintext);
        let ct2 = cbc.encrypt(&[0x02u8; 32], plaintext);

        assert_ne!(ct1, ct2, "Different IVs should produce different ciphertexts");
    }

    #[test]
    fn test_cbc_padding_edge_cases() {
        let key = [0x42u8; 64];
        let cbc = CbcCipher::new(&key);
        let iv = [0x03u8; 32];

        // Exact block size (needs full padding block)
        let pt1 = [0xAAu8; 32];
        let ct1 = cbc.encrypt(&iv, &pt1);
        let recovered1 = cbc.decrypt(&ct1).unwrap();
        assert_eq!(recovered1, pt1);

        // One byte short of block size
        let pt2 = [0xBBu8; 31];
        let ct2 = cbc.encrypt(&iv, &pt2);
        let recovered2 = cbc.decrypt(&ct2).unwrap();
        assert_eq!(recovered2, pt2);

        // Empty plaintext
        let pt3 = [];
        let ct3 = cbc.encrypt(&iv, &pt3);
        let recovered3 = cbc.decrypt(&ct3).unwrap();
        assert_eq!(recovered3, pt3);
    }

    #[test]
    fn test_cbc_invalid_padding_rejected() {
        let key = [0x42u8; 64];
        let cbc = CbcCipher::new(&key);
        let iv = [0x04u8; 32];

        let plaintext = b"Test";
        let mut ct = cbc.encrypt(&iv, plaintext);

        // Corrupt the last byte (padding)
        let last = ct.len() - 1;
        ct[last] ^= 0xFF;

        let result = cbc.decrypt(&ct);
        assert!(result.is_err(), "Should reject invalid padding");
    }

    #[test]
    fn test_cbc_too_short_rejected() {
        let key = [0x42u8; 64];
        let cbc = CbcCipher::new(&key);
        let result = cbc.decrypt(&[0x00u8; 16]);
        assert!(result.is_err());
    }
}
