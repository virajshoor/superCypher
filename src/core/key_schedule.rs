//! Blake3-based key schedule for SuperCypher-512.
//!
//! Derives all key material from a 512-bit (64-byte) master key using
//! Blake3 with domain-separated context strings. This ensures that
//! changing any bit of the master key produces a completely different
//! key schedule (Blake3 avalanche effect).
//!
//! ## Output
//!
//! - 34 round keys of 32 bytes each (1088 bytes): pre-whitening + 32 rounds + post-whitening
//! - 4 S-box seeds of 64 bytes each (256 bytes): for S-box generation
//! - 32 sets of ShiftRows offsets, 7 bytes each (224 bytes): per-round row shifts
//!
//! Total derived material: ~1568 bytes

use crate::core::sbox::Sbox;
use zeroize::Zeroize;

/// The complete expanded key schedule for SuperCypher-512.
#[derive(Clone, Zeroize)]
pub struct KeySchedule {
    /// 34 round keys: [0] = pre-whitening, [1..32] = rounds 1-32, [33] = post-whitening
    pub round_keys: [[u8; 32]; 34],
    /// 4 key-dependent S-boxes
    pub sboxes: [Sbox; 4],
    /// 32 sets of ShiftRows offsets (7 offsets per round, for rows 1-7)
    pub shift_offsets: [[u8; 7]; 32],
}

impl KeySchedule {
    /// Expand a 512-bit master key into the full key schedule.
    pub fn expand(master_key: &[u8; 64]) -> Self {
        // Step 1: Derive a master seed for the key schedule
        let ks_seed = blake3::derive_key(
            "SuperCypher-512 v1 key schedule master seed",
            master_key,
        );

        // Step 2: Create a keyed XOF from the master seed
        let mut xof = blake3::Hasher::new_keyed(&ks_seed);

        // Step 3: Derive round keys (34 * 32 = 1088 bytes)
        xof.update(b"SuperCypher-512 v1 round keys");
        let mut round_key_xof = xof.finalize_xof();
        let mut round_keys = [[0u8; 32]; 34];
        for rk in round_keys.iter_mut() {
            round_key_xof.fill(rk);
        }

        // Step 4: Derive S-box seeds (4 * 64 = 256 bytes)
        // Re-create XOF with same key for domain separation
        let mut xof2 = blake3::Hasher::new_keyed(&ks_seed);
        xof2.update(b"SuperCypher-512 v1 sbox seeds");
        let mut sbox_xof = xof2.finalize_xof();
        let mut sbox_seeds = [[0u8; 64]; 4];
        for seed in sbox_seeds.iter_mut() {
            sbox_xof.fill(seed);
        }

        // Step 5: Generate S-boxes from seeds
        let sboxes = crate::core::sbox::generate_sboxes_from_seeds(&sbox_seeds);

        // Step 6: Derive ShiftRows offsets (32 * 7 = 224 bytes)
        let mut xof3 = blake3::Hasher::new_keyed(&ks_seed);
        xof3.update(b"SuperCypher-512 v1 shift offsets");
        let mut shift_xof = xof3.finalize_xof();
        let mut shift_offsets = [[0u8; 7]; 32];
        for offsets in shift_offsets.iter_mut() {
            shift_xof.fill(offsets);
            // Reduce each offset modulo 4 (there are 4 columns)
            for o in offsets.iter_mut() {
                *o %= 4;
            }
        }

        KeySchedule {
            round_keys,
            sboxes,
            shift_offsets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_schedule_deterministic() {
        let key = [0x55u8; 64];
        let ks1 = KeySchedule::expand(&key);
        let ks2 = KeySchedule::expand(&key);

        // Round keys must match
        for i in 0..34 {
            assert_eq!(ks1.round_keys[i], ks2.round_keys[i],
                "Round key {} differs", i);
        }

        // S-boxes must match
        for i in 0..4 {
            assert_eq!(ks1.sboxes[i].forward, ks2.sboxes[i].forward,
                "S-box {} differs", i);
        }

        // Shift offsets must match
        for i in 0..32 {
            assert_eq!(ks1.shift_offsets[i], ks2.shift_offsets[i],
                "Shift offsets {} differ", i);
        }
    }

    #[test]
    fn test_key_schedule_avalanche() {
        let key1 = [0x00u8; 64];
        let mut key2 = [0x00u8; 64];
        key2[0] = 0x01; // Single bit difference

        let ks1 = KeySchedule::expand(&key1);
        let ks2 = KeySchedule::expand(&key2);

        // Count differing bytes in round keys
        let mut diff_count = 0;
        for i in 0..34 {
            for j in 0..32 {
                if ks1.round_keys[i][j] != ks2.round_keys[i][j] {
                    diff_count += 1;
                }
            }
        }
        // With Blake3 avalanche, roughly half the bytes should differ
        // (1088 bytes total, expect ~544 differences)
        assert!(diff_count > 400,
            "Only {} bytes differ in round keys (expected ~544)", diff_count);
    }

    #[test]
    fn test_shift_offsets_in_range() {
        let key = [0x77u8; 64];
        let ks = KeySchedule::expand(&key);
        for round in 0..32 {
            for offset in ks.shift_offsets[round].iter() {
                assert!(*offset < 4, "Offset {} >= 4 at round {}", offset, round);
            }
        }
    }
}
