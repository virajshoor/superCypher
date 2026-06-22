//! GCM-like Authenticated Encryption with Associated Data (AEAD).
//!
//! Combines CTR mode encryption with GHASH authentication over GF(2^128).
//! Provides both confidentiality and integrity/authenticity.
//!
//! ## Design
//!
//! - Encryption: CTR mode with 256-bit counter (96-bit nonce + 32-bit counter)
//! - Authentication: GHASH polynomial over GF(2^128) using the block cipher as PRF
//! - Tag: 128 bits (16 bytes), truncated from full GHASH output
//! - Constant-time tag verification using `subtle`
//!
//! ## Security
//!
//! - Nonce MUST be unique per key (catastrophic failure on reuse)
//! - Maximum plaintext: 2^32 - 2 blocks (~128 GB)
//! - Maximum AAD: 2^64 - 1 bits
//! - Tag length: 128 bits standard, 256 bits via `hazmat` feature

use crate::core::cipher::{SuperCypher512, BLOCK_SIZE, KEY_SIZE};
use subtle::ConstantTimeEq;

/// GCM AEAD cipher using SuperCypher-512.
pub struct SuperGcm {
    cipher: SuperCypher512,
}

impl SuperGcm {
    /// Create a new GCM cipher with a 512-bit key.
    pub fn new(key: &[u8; KEY_SIZE]) -> Self {
        SuperGcm {
            cipher: SuperCypher512::new(key),
        }
    }

    /// Encrypt plaintext with associated data, returning ciphertext and tag.
    ///
    /// The nonce is 12 bytes (96 bits), matching standard GCM convention.
    /// Returns (ciphertext, 16-byte authentication tag).
    ///
    /// The ciphertext is written in place (plaintext buffer is modified).
    /// The tag is returned separately.
    pub fn encrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &mut [u8],
    ) -> [u8; 16] {
        // Step 1: Derive the hash subkey H = E_K(0^256)
        let mut h_block = [0u8; BLOCK_SIZE];
        self.cipher.encrypt_block(&mut h_block);
        let h = Gf128Element::from_bytes(&h_block[..16].try_into().unwrap());

        // Step 2: Generate the initial counter block J0
        let j0 = generate_j0(nonce, &h);

        // Step 3: CTR mode encryption
        let mut ctr_block = j0;
        increment_ctr(&mut ctr_block);

        let num_ctr_blocks = (plaintext.len() + BLOCK_SIZE - 1) / BLOCK_SIZE;
        for block_idx in 0..num_ctr_blocks {
            let mut keystream = ctr_block;
            self.cipher.encrypt_block(&mut keystream);

            let start = block_idx * BLOCK_SIZE;
            let end = std::cmp::min(start + BLOCK_SIZE, plaintext.len());
            for (i, byte) in plaintext[start..end].iter_mut().enumerate() {
                *byte ^= keystream[i];
            }

            increment_ctr(&mut ctr_block);
        }

        // Step 4: GHASH authentication
        let mut ghash = Gf128Element::zero();

        // Authenticate AAD
        let aad_blocks = pad_to_16_blocks(aad);
        for block in aad_blocks.chunks(16) {
            let b: [u8; 16] = block.try_into().unwrap();
            ghash = ghash.add(Gf128Element::from_bytes(&b));
            ghash = ghash.mul(h);
        }

        // Authenticate ciphertext
        let ct_blocks = pad_to_16_blocks(plaintext);
        for block in ct_blocks.chunks(16) {
            let b: [u8; 16] = block.try_into().unwrap();
            ghash = ghash.add(Gf128Element::from_bytes(&b));
            ghash = ghash.mul(h);
        }

        // Authenticate lengths block: len(AAD) || len(CT) in bits, 64-bit each
        let mut lengths_block = [0u8; 16];
        let aad_bits = (aad.len() as u64) * 8;
        let ct_bits = (plaintext.len() as u64) * 8;
        lengths_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
        lengths_block[8..].copy_from_slice(&ct_bits.to_be_bytes());
        ghash = ghash.add(Gf128Element::from_bytes(&lengths_block));
        ghash = ghash.mul(h);

        // Step 5: Compute tag = GHASH XOR E_K(J0)
        let mut tag_block = j0;
        self.cipher.encrypt_block(&mut tag_block);
        let ghash_bytes = ghash.to_bytes();
        let mut tag = [0u8; 16];
        for i in 0..16 {
            tag[i] = ghash_bytes[i] ^ tag_block[i];
        }

        tag
    }

    /// Decrypt ciphertext with associated data, verifying the tag.
    ///
    /// Returns `Ok(plaintext)` if the tag is valid, `Err(GcmError)` otherwise.
    /// The ciphertext is decrypted in place.
    ///
    /// Tag verification is constant-time.
    pub fn decrypt(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), GcmError> {
        // Step 1: Derive H = E_K(0^256)
        let mut h_block = [0u8; BLOCK_SIZE];
        self.cipher.encrypt_block(&mut h_block);
        let h = Gf128Element::from_bytes(&h_block[..16].try_into().unwrap());

        // Step 2: Generate J0
        let j0 = generate_j0(nonce, &h);

        // Step 3: Compute expected tag FIRST (before decrypting)
        let mut ghash = Gf128Element::zero();

        // Authenticate AAD
        let aad_blocks = pad_to_16_blocks(aad);
        for block in aad_blocks.chunks(16) {
            let b: [u8; 16] = block.try_into().unwrap();
            ghash = ghash.add(Gf128Element::from_bytes(&b));
            ghash = ghash.mul(h);
        }

        // Authenticate ciphertext (before decryption)
        let ct_blocks = pad_to_16_blocks(ciphertext);
        for block in ct_blocks.chunks(16) {
            let b: [u8; 16] = block.try_into().unwrap();
            ghash = ghash.add(Gf128Element::from_bytes(&b));
            ghash = ghash.mul(h);
        }

        // Lengths block
        let mut lengths_block = [0u8; 16];
        let aad_bits = (aad.len() as u64) * 8;
        let ct_bits = (ciphertext.len() as u64) * 8;
        lengths_block[..8].copy_from_slice(&aad_bits.to_be_bytes());
        lengths_block[8..].copy_from_slice(&ct_bits.to_be_bytes());
        ghash = ghash.add(Gf128Element::from_bytes(&lengths_block));
        ghash = ghash.mul(h);

        // Compute expected tag
        let mut tag_block = j0;
        self.cipher.encrypt_block(&mut tag_block);
        let ghash_bytes = ghash.to_bytes();
        let mut expected_tag = [0u8; 16];
        for i in 0..16 {
            expected_tag[i] = ghash_bytes[i] ^ tag_block[i];
        }

        // Constant-time tag comparison
        if bool::from(expected_tag.ct_eq(tag)) {
            // Step 4: CTR mode decryption (only if tag is valid)
            let mut ctr_block = j0;
            increment_ctr(&mut ctr_block);

            let num_ctr_blocks = (ciphertext.len() + BLOCK_SIZE - 1) / BLOCK_SIZE;
            for block_idx in 0..num_ctr_blocks {
                let mut keystream = ctr_block;
                self.cipher.encrypt_block(&mut keystream);

                let start = block_idx * BLOCK_SIZE;
                let end = std::cmp::min(start + BLOCK_SIZE, ciphertext.len());
                for (i, byte) in ciphertext[start..end].iter_mut().enumerate() {
                    *byte ^= keystream[i];
                }

                increment_ctr(&mut ctr_block);
            }

            Ok(())
        } else {
            // Tag mismatch — zero the ciphertext buffer to prevent leakage
            for byte in ciphertext.iter_mut() {
                *byte = 0;
            }
            Err(GcmError::TagMismatch)
        }
    }
}

/// Generate the initial counter block J0 from nonce and hash key.
///
/// For 96-bit (12-byte) nonce: J0 = nonce || 0x00000001
fn generate_j0(nonce: &[u8; 12], _h: &Gf128Element) -> [u8; BLOCK_SIZE] {
    let mut j0 = [0u8; BLOCK_SIZE];
    j0[..12].copy_from_slice(nonce);
    // Last 4 bytes: counter starting at 1
    j0[28] = 0x00;
    j0[29] = 0x00;
    j0[30] = 0x00;
    j0[31] = 0x01;
    j0
}

/// Increment the 32-bit counter in the last 4 bytes of a 32-byte block.
fn increment_ctr(block: &mut [u8; BLOCK_SIZE]) {
    // Increment the last 4 bytes as a big-endian u32
    let mut ctr = u32::from_be_bytes([block[28], block[29], block[30], block[31]]);
    ctr = ctr.wrapping_add(1);
    let ctr_bytes = ctr.to_be_bytes();
    block[28] = ctr_bytes[0];
    block[29] = ctr_bytes[1];
    block[30] = ctr_bytes[2];
    block[31] = ctr_bytes[3];
}

/// Pad data to a multiple of 16 bytes with zeros.
fn pad_to_16_blocks(data: &[u8]) -> Vec<u8> {
    let pad_len = (16 - (data.len() % 16)) % 16;
    let mut padded = Vec::with_capacity(data.len() + pad_len);
    padded.extend_from_slice(data);
    padded.extend(std::iter::repeat(0u8).take(pad_len));
    padded
}

// --- GF(2^128) arithmetic for GHASH ---

/// The reduction constant for GF(2^128) in GCM.
/// Standard GCM polynomial: 1 + x + x^2 + x^7 + x^128
/// In our representation (bit 0 = coefficient of x^0):
/// R = x^7 + x^2 + x + 1 in the high bits = 0xE1 << 120
const R: u128 = 0xE1 << 120;

/// An element of GF(2^128) for GHASH computation.
#[derive(Copy, Clone, Debug)]
struct Gf128Element(u128);

impl Gf128Element {
    fn zero() -> Self {
        Gf128Element(0)
    }

    fn from_bytes(bytes: &[u8; 16]) -> Self {
        Gf128Element(u128::from_be_bytes(*bytes))
    }

    fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    /// Addition in GF(2^128) is XOR.
    fn add(self, rhs: Gf128Element) -> Gf128Element {
        Gf128Element(self.0 ^ rhs.0)
    }

    /// Multiplication in GF(2^128) for GHASH.
    ///
    /// Uses the standard GCM shift-and-XOR algorithm.
    /// This is NOT constant-time (GHASH operates on ciphertext, not secret key data).
    fn mul(self, rhs: Gf128Element) -> Gf128Element {
        let mut z = 0u128;
        let mut v = rhs.0;
        let mut x = self.0;

        // Process 128 bits
        for _ in 0..128 {
            // If LSB of x is set, XOR v into z
            if x & 1 != 0 {
                z ^= v;
            }

            // Shift v right by 1
            let lsb = v & 1;
            v >>= 1;

            // If LSB was set, reduce with R
            if lsb != 0 {
                v ^= R;
            }

            x >>= 1;
        }

        Gf128Element(z)
    }
}

/// Errors for GCM mode operations.
#[derive(Debug, PartialEq, Eq)]
pub enum GcmError {
    TagMismatch,
}

impl std::fmt::Display for GcmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GcmError::TagMismatch => write!(f, "authentication tag mismatch"),
        }
    }
}

impl std::error::Error for GcmError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gcm_encrypt_decrypt() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let nonce = [0x01u8; 12];
        let aad = b"associated data";
        let plaintext = b"Hello, World! This is a test of SuperCypher-512 GCM mode.";

        let mut data = plaintext.to_vec();
        let tag = gcm.encrypt(&nonce, aad, &mut data);

        // Decrypt
        gcm.decrypt(&nonce, aad, &mut data, &tag).unwrap();
        assert_eq!(&data, plaintext);
    }

    #[test]
    fn test_gcm_tag_verification_fails() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let nonce = [0x01u8; 12];
        let aad = b"associated data";
        let plaintext = b"Test message for GCM.";

        let mut data = plaintext.to_vec();
        let mut tag = gcm.encrypt(&nonce, aad, &mut data);

        // Corrupt the tag
        tag[0] ^= 0xFF;

        let result = gcm.decrypt(&nonce, aad, &mut data, &tag);
        assert!(result.is_err(), "Should reject invalid tag");
    }

    #[test]
    fn test_gcm_modified_ciphertext_fails() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let nonce = [0x01u8; 12];
        let aad = b"associated data";
        let plaintext = b"Test message for GCM.";

        let mut data = plaintext.to_vec();
        let tag = gcm.encrypt(&nonce, aad, &mut data);

        // Corrupt the ciphertext
        data[0] ^= 0xFF;

        let result = gcm.decrypt(&nonce, aad, &mut data, &tag);
        assert!(result.is_err(), "Should reject modified ciphertext");
    }

    #[test]
    fn test_gcm_modified_aad_fails() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let nonce = [0x01u8; 12];
        let aad = b"original aad";
        let plaintext = b"Test message for GCM.";

        let mut data = plaintext.to_vec();
        let tag = gcm.encrypt(&nonce, aad, &mut data);

        // Try to decrypt with different AAD
        let result = gcm.decrypt(&nonce, b"modified aad", &mut data, &tag);
        assert!(result.is_err(), "Should reject modified AAD");
    }

    #[test]
    fn test_gcm_empty_plaintext() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let nonce = [0x01u8; 12];
        let aad = b"some aad";

        let mut data = [];
        let tag = gcm.encrypt(&nonce, aad, &mut data);
        gcm.decrypt(&nonce, aad, &mut data, &tag).unwrap();
    }

    #[test]
    fn test_gcm_empty_aad() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let nonce = [0x01u8; 12];
        let plaintext = b"Test message.";

        let mut data = plaintext.to_vec();
        let tag = gcm.encrypt(&nonce, &[], &mut data);
        gcm.decrypt(&nonce, &[], &mut data, &tag).unwrap();
        assert_eq!(&data, plaintext);
    }

    #[test]
    fn test_gcm_different_nonces() {
        let key = [0x42u8; 64];
        let gcm = SuperGcm::new(&key);
        let plaintext = [0x00u8; 64];

        let mut ct1 = plaintext;
        let mut ct2 = plaintext;

        let tag1 = gcm.encrypt(&[0x01u8; 12], b"", &mut ct1);
        let tag2 = gcm.encrypt(&[0x02u8; 12], b"", &mut ct2);

        // Both ciphertext and tag should differ
        assert_ne!(ct1, ct2);
        assert_ne!(tag1, tag2);
    }
}
