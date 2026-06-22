//! XTS (XEX-based Tweaked-codebook mode with ciphertext Stealing) mode.
//!
//! Designed for disk encryption. Uses two independent 512-bit keys and
//! a tweak (typically the logical sector number).
//!
//! ## Design
//!
//! - Two independent SuperCypher-512 instances (key1 for encryption, key2 for tweak)
//! - 128-bit tweak expanded to a 256-bit tweak initial value via E_K2(tweak)
//! - Ciphertext stealing (IEEE 1619) for non-block-aligned sectors
//! - Tweak multiplied by x in GF(2^128) per block (little-endian)
//!
//! ## Security
//!
//! - Key1 and Key2 MUST be independent
//! - Tweak MUST be unique per data unit
//! - No authentication: XTS provides confidentiality only

use crate::core::cipher::{SuperCypher512, BLOCK_SIZE, KEY_SIZE};

/// XTS mode cipher for disk encryption.
pub struct XtsCipher {
    /// Cipher for encryption/decryption.
    cipher1: SuperCypher512,
    /// Cipher for tweak generation.
    cipher2: SuperCypher512,
}

impl XtsCipher {
    /// Create a new XTS cipher with two independent 512-bit keys.
    pub fn new(key1: &[u8; KEY_SIZE], key2: &[u8; KEY_SIZE]) -> Self {
        XtsCipher {
            cipher1: SuperCypher512::new(key1),
            cipher2: SuperCypher512::new(key2),
        }
    }

    /// Encrypt a data unit (sector) in place.
    ///
    /// The tweak is a 128-bit value (typically the logical sector number).
    /// The data length must be at least BLOCK_SIZE bytes (one block).
    /// Uses ciphertext stealing for non-block-aligned data.
    pub fn encrypt_sector(&self, tweak: u128, data: &mut [u8]) {
        assert!(
            data.len() >= BLOCK_SIZE,
            "XTS requires at least one full block ({} bytes), got {}",
            BLOCK_SIZE,
            data.len()
        );

        let total = data.len();
        let remainder = total % BLOCK_SIZE;

        if remainder == 0 {
            // No ciphertext stealing needed
            let n = total / BLOCK_SIZE;
            let mut t = self.make_tweak(tweak);
            for i in 0..n {
                self.xex_encrypt_block(&mut data[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE], &t);
                gf128_mul_x(&mut t);
            }
            return;
        }

        // Ciphertext stealing (IEEE 1619)
        let m = total / BLOCK_SIZE; // number of full blocks; last partial is block m (index m)
        let rr = remainder; // bytes in the partial last block

        // Encrypt blocks 0..m-1 normally (full blocks, indices 0..=m-1)
        let mut t = self.make_tweak(tweak);
        for i in 0..m {
            self.xex_encrypt_block(&mut data[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE], &t);
            gf128_mul_x(&mut t);
        }
        // Now t = T[m], the tweak for the partial block index m.

        // data[m-1] is the last full block (already encrypted above -> C_full).
        // data[m] is the partial block (rr bytes of plaintext, indices m*BLOCK_SIZE..total).

        // Step A: take the encrypted full block C_full = data[(m-1)*B .. m*B]
        let mut c_full: [u8; BLOCK_SIZE] = data[(m - 1) * BLOCK_SIZE..m * BLOCK_SIZE]
            .try_into()
            .unwrap();

        // Step B: C[m] (partial, rr bytes) = first rr bytes of C_full
        let c_part: Vec<u8> = c_full[..rr].to_vec();

        // Step C: stolen block CS = P_part (rr bytes) || C_full[rr..B] (B-rr bytes)
        let mut cs = [0u8; BLOCK_SIZE];
        cs[..rr].copy_from_slice(&data[m * BLOCK_SIZE..total]); // partial plaintext
        cs[rr..].copy_from_slice(&c_full[rr..]); // ciphertext tail

        // Step D: encrypt CS with tweak T[m] -> C[m-1] (full block)
        self.xex_encrypt_block(&mut cs, &t);

        // Write back: C[m-1] (full) = cs, C[m] (partial, rr bytes) = c_part
        data[(m - 1) * BLOCK_SIZE..m * BLOCK_SIZE].copy_from_slice(&cs);
        data[m * BLOCK_SIZE..total].copy_from_slice(&c_part);
    }

    /// Decrypt a data unit (sector) in place.
    pub fn decrypt_sector(&self, tweak: u128, data: &mut [u8]) {
        assert!(
            data.len() >= BLOCK_SIZE,
            "XTS requires at least one full block"
        );

        let total = data.len();
        let remainder = total % BLOCK_SIZE;

        if remainder == 0 {
            let n = total / BLOCK_SIZE;
            let mut t = self.make_tweak(tweak);
            for i in 0..n {
                self.xex_decrypt_block(&mut data[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE], &t);
                gf128_mul_x(&mut t);
            }
            return;
        }

        // Ciphertext stealing reverse
        let m = total / BLOCK_SIZE; // last full block index m-1; partial block index m
        let rr = remainder;

        // Compute tweak T[m] (advance m times from initial tweak)
        let mut t = self.make_tweak(tweak);
        for _ in 0..m {
            gf128_mul_x(&mut t);
        }
        // t = T[m]

        // C[m-1] is the full ciphertext block (encrypted with T[m]).
        // C[m] is the partial ciphertext block (rr bytes).
        let c_m1: [u8; BLOCK_SIZE] = data[(m - 1) * BLOCK_SIZE..m * BLOCK_SIZE]
            .try_into()
            .unwrap();
        let c_m: Vec<u8> = data[m * BLOCK_SIZE..total].to_vec(); // rr bytes

        // Decrypt C[m-1] with T[m] -> CS
        let mut cs = c_m1;
        self.xex_decrypt_block(&mut cs, &t);
        // CS = P_part (rr bytes) || C_full_tail (B-rr bytes)

        // Reconstruct C_full = c_m (rr bytes) || CS[rr..B] (B-rr bytes)
        let mut c_full = [0u8; BLOCK_SIZE];
        c_full[..rr].copy_from_slice(&c_m);
        c_full[rr..].copy_from_slice(&cs[rr..]);

        // Compute tweak T[m-1]
        let mut t_m1 = self.make_tweak(tweak);
        for _ in 0..(m - 1) {
            gf128_mul_x(&mut t_m1);
        }

        // Decrypt C_full with T[m-1] -> P_full (block m-1)
        let mut p_full = c_full;
        self.xex_decrypt_block(&mut p_full, &t_m1);

        // P_part = CS[0..rr] (block m, partial)
        let p_part: &[u8] = &cs[..rr];

        // Write back: P[m-1] (full) = p_full, P[m] (partial) = p_part
        data[(m - 1) * BLOCK_SIZE..m * BLOCK_SIZE].copy_from_slice(&p_full);
        data[m * BLOCK_SIZE..total].copy_from_slice(p_part);

        // Decrypt blocks 0..m-1 normally
        let mut t0 = self.make_tweak(tweak);
        for i in 0..(m - 1) {
            self.xex_decrypt_block(&mut data[i * BLOCK_SIZE..(i + 1) * BLOCK_SIZE], &t0);
            gf128_mul_x(&mut t0);
        }
    }

    /// Compute the initial tweak value T = E_K2(tweak as 256-bit block).
    fn make_tweak(&self, tweak: u128) -> [u8; BLOCK_SIZE] {
        let mut t = [0u8; BLOCK_SIZE];
        t[..16].copy_from_slice(&tweak.to_be_bytes());
        self.cipher2.encrypt_block(&mut t);
        t
    }

    /// XEX encrypt one block: C = E_K1(P XOR T) XOR T.
    fn xex_encrypt_block(&self, block: &mut [u8], t: &[u8; BLOCK_SIZE]) {
        for (b, tb) in block.iter_mut().zip(t.iter()) {
            *b ^= tb;
        }
        let mut blk: [u8; BLOCK_SIZE] = block.try_into().unwrap();
        self.cipher1.encrypt_block(&mut blk);
        for (b, tb) in blk.iter_mut().zip(t.iter()) {
            *b ^= tb;
        }
        block.copy_from_slice(&blk);
    }

    /// XEX decrypt one block: P = D_K1(C XOR T) XOR T.
    fn xex_decrypt_block(&self, block: &mut [u8], t: &[u8; BLOCK_SIZE]) {
        for (b, tb) in block.iter_mut().zip(t.iter()) {
            *b ^= tb;
        }
        let mut blk: [u8; BLOCK_SIZE] = block.try_into().unwrap();
        self.cipher1.decrypt_block(&mut blk);
        for (b, tb) in blk.iter_mut().zip(t.iter()) {
            *b ^= tb;
        }
        block.copy_from_slice(&blk);
    }
}

/// Multiply a 32-byte tweak value by x in GF(2^128) (little-endian, XTS convention).
fn gf128_mul_x(tweak: &mut [u8; BLOCK_SIZE]) {
    let mut carry = 0u8;
    for byte in tweak[..16].iter_mut() {
        let new_carry = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = new_carry;
    }
    // GF(2^128) reduction polynomial: x^128 + x^7 + x^2 + x + 1 -> constant 0x87 (LE)
    if carry != 0 {
        tweak[0] ^= 0x87;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xts_roundtrip_exact_blocks() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64];
        let xts = XtsCipher::new(&key1, &key2);

        let mut data = [0xAAu8; 64]; // 2 blocks exactly
        let original = data;

        xts.encrypt_sector(0, &mut data);
        assert_ne!(data, original);

        xts.decrypt_sector(0, &mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn test_xts_roundtrip_with_stealing() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64];
        let xts = XtsCipher::new(&key1, &key2);

        // 80 bytes = 2 full blocks + 16-byte partial (requires ciphertext stealing)
        let mut data = [0xBBu8; 80];
        let original = data;

        xts.encrypt_sector(1, &mut data);
        assert_ne!(data, original);

        xts.decrypt_sector(1, &mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn test_xts_stealing_small_remainder() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64];
        let xts = XtsCipher::new(&key1, &key2);

        // 33 bytes = 1 full block + 1-byte partial
        let mut data = [0xCCu8; 33];
        let original = data;

        xts.encrypt_sector(2, &mut data);
        xts.decrypt_sector(2, &mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn test_xts_different_tweaks() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64];
        let xts = XtsCipher::new(&key1, &key2);

        let mut data1 = [0xCCu8; 64];
        let mut data2 = [0xCCu8; 64];

        xts.encrypt_sector(0, &mut data1);
        xts.encrypt_sector(1, &mut data2);

        assert_ne!(data1, data2, "Different tweaks should produce different ciphertexts");
    }

    #[test]
    fn test_xts_different_keys() {
        let key1a = [0x42u8; 64];
        let key2a = [0x43u8; 64];
        let key1b = [0x44u8; 64];
        let key2b = [0x45u8; 64];

        let xts1 = XtsCipher::new(&key1a, &key2a);
        let xts2 = XtsCipher::new(&key1b, &key2b);

        let mut data1 = [0xDDu8; 64];
        let mut data2 = [0xDDu8; 64];

        xts1.encrypt_sector(0, &mut data1);
        xts2.encrypt_sector(0, &mut data2);

        assert_ne!(data1, data2);
    }

    #[test]
    fn test_xts_minimum_size() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64];
        let xts = XtsCipher::new(&key1, &key2);

        let mut data = [0xEEu8; 32];
        let original = data;

        xts.encrypt_sector(0, &mut data);
        xts.decrypt_sector(0, &mut data);
        assert_eq!(data, original);
    }
}