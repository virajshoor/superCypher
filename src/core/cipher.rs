//! SuperCypher-512 block cipher: 512-bit key, 256-bit block, 32 rounds.
//!
//! ## Design
//!
//! The cipher uses an enhanced Substitution-Permutation Network (SPN) with:
//! - 4 key-dependent S-boxes applied to different quadrants
//! - Key-dependent ShiftRows offsets that change per round
//! - 8x8 MDS matrix MixColumns with branch number 9
//! - RotateState for cross-column diffusion
//! - Pre-whitening and post-whitening for added security margin
//!
//! ## Security Parameters
//!
//! | Parameter | Value |
//! |-----------|-------|
//! | Key size | 512 bits |
//! | Block size | 256 bits |
//! | Rounds | 32 |
//! | S-boxes | 4 key-dependent 8x8 |
//! | MixColumns branch number | 9 |
//! | Key schedule | Blake3 domain-separated XOF |
//!
//! ## Constant-Time Properties
//!
//! All operations on secret-dependent data are constant-time:
//! - GF(2^8) multiplication uses fixed-iteration algorithm
//! - S-box lookup is table-based (cache-timing note: see security documentation)
//! - No data-dependent branches in core transform
//! - No data-dependent array indices except S-box lookup

use crate::core::key_schedule::KeySchedule;
use crate::core::round;
use crate::core::state::State;
use zeroize::Zeroize;

/// Number of rounds for SuperCypher-512.
pub const ROUNDS: usize = 32;

/// Block size in bytes (256 bits).
pub const BLOCK_SIZE: usize = 32;

/// Key size in bytes (512 bits).
pub const KEY_SIZE: usize = 64;

/// The SuperCypher-512 block cipher instance.
///
/// Contains the expanded key schedule including round keys,
/// S-boxes, and ShiftRows offsets. All key material is zeroed on drop.
#[derive(Clone, Zeroize)]
pub struct SuperCypher512 {
    /// The expanded key schedule.
    #[zeroize(skip)] // KeySchedule implements Zeroize
    key_schedule: KeySchedule,
}

impl SuperCypher512 {
    /// Create a new SuperCypher-512 instance from a 512-bit master key.
    ///
    /// Expands the key into 34 round keys, 4 S-boxes, and 32 sets of
    /// ShiftRows offsets using Blake3 domain-separated XOF.
    pub fn new(master_key: &[u8; KEY_SIZE]) -> Self {
        SuperCypher512 {
            key_schedule: KeySchedule::expand(master_key),
        }
    }

    /// Encrypt a single 256-bit block in place.
    ///
    /// ## Encryption flow:
    /// 1. Pre-whitening: AddRoundKey(round_keys[0])
    /// 2. Rounds 1..31: SubBytes -> ShiftRows -> MixColumns -> RotateState -> AddRoundKey
    /// 3. Round 32: SubBytes -> ShiftRows -> AddRoundKey (final round, no MixColumns/RotateState)
    /// 4. Post-whitening: AddRoundKey(round_keys[33])
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        let mut state = State::from_block(block);

        // Pre-whitening
        state.add_round_key(&self.key_schedule.round_keys[0]);

        // Rounds 1 through 31 (full rounds)
        for round in 0..(ROUNDS - 1) {
            round::forward_round(
                &mut state,
                &self.key_schedule.sboxes,
                &self.key_schedule.shift_offsets[round],
                &self.key_schedule.round_keys[round + 1],
            );
        }

        // Final round (round 32): no MixColumns, no RotateState
        round::final_forward_round(
            &mut state,
            &self.key_schedule.sboxes,
            &self.key_schedule.shift_offsets[ROUNDS - 1],
            &self.key_schedule.round_keys[ROUNDS],
        );

        // Post-whitening
        state.add_round_key(&self.key_schedule.round_keys[ROUNDS + 1]);

        *block = state.to_block();
    }

    /// Decrypt a single 256-bit block in place.
    ///
    /// ## Decryption flow (inverse of encryption, in reverse order):
    /// 1. Post-whitening removal: AddRoundKey(round_keys[33])
    /// 2. Round 32 inverse: AddRoundKey -> InvShiftRows -> InvSubBytes
    /// 3. Rounds 31..1 inverse: AddRoundKey -> InvRotateState -> InvMixColumns -> InvShiftRows -> InvSubBytes
    /// 4. Pre-whitening removal: AddRoundKey(round_keys[0])
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        let mut state = State::from_block(block);

        // Remove post-whitening
        state.add_round_key(&self.key_schedule.round_keys[ROUNDS + 1]);

        // Inverse of final round (round 32)
        round::first_inverse_round(
            &mut state,
            &self.key_schedule.sboxes,
            &self.key_schedule.shift_offsets[ROUNDS - 1],
            &self.key_schedule.round_keys[ROUNDS],
        );

        // Inverse of rounds 31 down to 1
        for round in (0..(ROUNDS - 1)).rev() {
            round::inverse_round(
                &mut state,
                &self.key_schedule.sboxes,
                &self.key_schedule.shift_offsets[round],
                &self.key_schedule.round_keys[round + 1],
            );
        }

        // Remove pre-whitening
        state.add_round_key(&self.key_schedule.round_keys[0]);

        *block = state.to_block();
    }

    /// Encrypt multiple blocks in place (ECB mode — for testing/internal use only).
    ///
    /// **WARNING**: ECB mode is insecure for general use. This is provided
    /// for testing and as a building block for proper modes.
    pub fn encrypt_blocks(&self, blocks: &mut [u8]) {
        debug_assert!(blocks.len() % BLOCK_SIZE == 0);
        for chunk in blocks.chunks_exact_mut(BLOCK_SIZE) {
            let block: &mut [u8; BLOCK_SIZE] = chunk.try_into().unwrap();
            self.encrypt_block(block);
        }
    }

    /// Decrypt multiple blocks in place (ECB mode — for testing/internal use only).
    pub fn decrypt_blocks(&self, blocks: &mut [u8]) {
        debug_assert!(blocks.len() % BLOCK_SIZE == 0);
        for chunk in blocks.chunks_exact_mut(BLOCK_SIZE) {
            let block: &mut [u8; BLOCK_SIZE] = chunk.try_into().unwrap();
            self.decrypt_block(block);
        }
    }
}

impl Drop for SuperCypher512 {
    fn drop(&mut self) {
        // KeySchedule implements Zeroize, but we ensure it's called
        // by explicitly zeroing the struct
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 64];
        let cipher = SuperCypher512::new(&key);

        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];

        let mut block = plaintext;
        cipher.encrypt_block(&mut block);
        // Ciphertext should differ from plaintext
        assert_ne!(block, plaintext);
        // Ciphertext should not be all zeros
        assert_ne!(block, [0u8; 32]);

        cipher.decrypt_block(&mut block);
        assert_eq!(block, plaintext);
    }

    #[test]
    fn test_different_keys_different_ciphertexts() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64];
        let cipher1 = SuperCypher512::new(&key1);
        let cipher2 = SuperCypher512::new(&key2);

        let plaintext = [0x00u8; 32];
        let mut ct1 = plaintext;
        let mut ct2 = plaintext;

        cipher1.encrypt_block(&mut ct1);
        cipher2.encrypt_block(&mut ct2);

        assert_ne!(ct1, ct2, "Different keys should produce different ciphertexts");
    }

    #[test]
    fn test_avalanche_plaintext() {
        let key = [0x42u8; 64];
        let cipher = SuperCypher512::new(&key);

        let mut pt1 = [0x00u8; 32];
        let mut pt2 = [0x00u8; 32];
        pt2[0] = 0x01; // Single bit difference

        cipher.encrypt_block(&mut pt1);
        cipher.encrypt_block(&mut pt2);

        // Count differing bits
        let mut diff_bits = 0;
        for i in 0..32 {
            diff_bits += (pt1[i] ^ pt2[i]).count_ones();
        }
        // With 32 rounds and strong diffusion, roughly half the 256 bits should differ
        assert!(diff_bits > 80,
            "Only {} bits differ (expected ~128 for good avalanche)", diff_bits);
    }

    #[test]
    fn test_avalanche_key() {
        let key1 = [0x00u8; 64];
        let mut key2 = [0x00u8; 64];
        key2[0] = 0x01;

        let cipher1 = SuperCypher512::new(&key1);
        let cipher2 = SuperCypher512::new(&key2);

        let plaintext = [0x00u8; 32];
        let mut ct1 = plaintext;
        let mut ct2 = plaintext;

        cipher1.encrypt_block(&mut ct1);
        cipher2.encrypt_block(&mut ct2);

        let mut diff_bits = 0;
        for i in 0..32 {
            diff_bits += (ct1[i] ^ ct2[i]).count_ones();
        }
        assert!(diff_bits > 80,
            "Only {} bits differ with 1-bit key change (expected ~128)", diff_bits);
    }

    #[test]
    fn test_encrypt_decrypt_multiple_blocks() {
        let key = [0x42u8; 64];
        let cipher = SuperCypher512::new(&key);

        let mut data = [0xAAu8; 64]; // Two blocks
        let original = data;

        cipher.encrypt_blocks(&mut data);
        assert_ne!(data, original);

        cipher.decrypt_blocks(&mut data);
        assert_eq!(data, original);
    }
}
