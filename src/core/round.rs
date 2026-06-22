//! Single round transformation for SuperCypher-512.
//!
//! Each round consists of 5 operations:
//! 1. SubBytes — apply 4 key-dependent S-boxes to 4 quadrants
//! 2. ShiftRows — key-dependent cyclic row shifts
//! 3. MixColumns — 8x8 MDS matrix multiplication per column
//! 4. RotateState — 90-degree state rotation for cross-column diffusion
//! 5. AddRoundKey — XOR round key into state

use crate::core::state::State;
use crate::core::sbox::Sbox;

/// Apply a single forward round transformation.
#[inline]
pub fn forward_round(
    state: &mut State,
    sboxes: &[Sbox; 4],
    shift_offsets: &[u8; 7],
    round_key: &[u8; 32],
) {
    state.sub_bytes(sboxes);
    state.shift_rows(shift_offsets);
    state.mix_columns();
    state.rotate_state();
    state.add_round_key(round_key);
}

/// Apply a single inverse round transformation.
#[inline]
pub fn inverse_round(
    state: &mut State,
    sboxes: &[Sbox; 4],
    shift_offsets: &[u8; 7],
    round_key: &[u8; 32],
) {
    state.add_round_key(round_key);
    state.inv_rotate_state();
    state.inv_mix_columns();
    state.inv_shift_rows(shift_offsets);
    state.inv_sub_bytes(sboxes);
}

/// Apply the final forward round (no MixColumns, no RotateState).
///
/// The last round omits MixColumns and RotateState so that the
/// decryption can start with the inverse of the same operations.
/// This follows the standard SPN design pattern (like AES).
#[inline]
pub fn final_forward_round(
    state: &mut State,
    sboxes: &[Sbox; 4],
    shift_offsets: &[u8; 7],
    round_key: &[u8; 32],
) {
    state.sub_bytes(sboxes);
    state.shift_rows(shift_offsets);
    state.add_round_key(round_key);
}

/// Apply the first inverse round (no InvMixColumns, no InvRotateState).
#[inline]
pub fn first_inverse_round(
    state: &mut State,
    sboxes: &[Sbox; 4],
    shift_offsets: &[u8; 7],
    round_key: &[u8; 32],
) {
    state.add_round_key(round_key);
    state.inv_shift_rows(shift_offsets);
    state.inv_sub_bytes(sboxes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::key_schedule::KeySchedule;

    #[test]
    fn test_round_roundtrip() {
        let key = [0x42u8; 64];
        let ks = KeySchedule::expand(&key);

        let block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];

        let mut state = State::from_block(&block);
        let original = state.to_block();

        // Apply forward then inverse round
        forward_round(&mut state, &ks.sboxes, &ks.shift_offsets[0], &ks.round_keys[1]);
        inverse_round(&mut state, &ks.sboxes, &ks.shift_offsets[0], &ks.round_keys[1]);

        assert_eq!(state.to_block(), original);
    }
}
