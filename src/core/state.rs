//! 256-bit block state representation.
//!
//! The state is organized as an 8x4 matrix of bytes (8 rows, 4 columns).
//! Each of the 4 S-boxes covers 2 rows (8 bytes = one quadrant).
//!
//! ## Layout
//!
//! ```text
//! Row 0: b[0],  b[1],  b[2],  b[3]    <- S-box 0 (quadrant 0)
//! Row 1: b[4],  b[5],  b[6],  b[7]    <- S-box 0
//! Row 2: b[8],  b[9],  b[10], b[11]   <- S-box 1 (quadrant 1)
//! Row 3: b[12], b[13], b[14], b[15]   <- S-box 1
//! Row 4: b[16], b[17], b[18], b[19]   <- S-box 2 (quadrant 2)
//! Row 5: b[20], b[21], b[22], b[23]   <- S-box 2
//! Row 6: b[24], b[25], b[26], b[27]   <- S-box 3 (quadrant 3)
//! Row 7: b[28], b[29], b[30], b[31]   <- S-box 3
//! ```
//!
//! MixColumns operates on each 8-byte column independently.

use crate::core::mds;
use crate::core::sbox::Sbox;
use zeroize::Zeroize;

/// The 256-bit block state: 32 bytes organized as 8 rows x 4 columns.
#[derive(Clone, Debug, Zeroize)]
pub struct State {
    /// Raw bytes of the state, indexed as [row][col].
    pub bytes: [[u8; 4]; 8],
}

impl State {
    /// Create a state from a 32-byte block.
    pub fn from_block(block: &[u8; 32]) -> Self {
        let mut bytes = [[0u8; 4]; 8];
        for row in 0..8 {
            for col in 0..4 {
                bytes[row][col] = block[row * 4 + col];
            }
        }
        State { bytes }
    }

    /// Export the state as a 32-byte block.
    pub fn to_block(&self) -> [u8; 32] {
        let mut block = [0u8; 32];
        for row in 0..8 {
            for col in 0..4 {
                block[row * 4 + col] = self.bytes[row][col];
            }
        }
        block
    }

    /// Apply SubBytes: each quadrant gets its own S-box.
    ///
    /// - Rows 0-1: S-box 0
    /// - Rows 2-3: S-box 1
    /// - Rows 4-5: S-box 2
    /// - Rows 6-7: S-box 3
    pub fn sub_bytes(&mut self, sboxes: &[Sbox; 4]) {
        for row in 0..8 {
            let sbox_idx = row / 2;
            for col in 0..4 {
                self.bytes[row][col] = sboxes[sbox_idx].apply(self.bytes[row][col]);
            }
        }
    }

    /// Apply inverse SubBytes.
    pub fn inv_sub_bytes(&mut self, sboxes: &[Sbox; 4]) {
        for row in 0..8 {
            let sbox_idx = row / 2;
            for col in 0..4 {
                self.bytes[row][col] = sboxes[sbox_idx].apply_inv(self.bytes[row][col]);
            }
        }
    }

    /// Apply ShiftRows with key-dependent offsets.
    ///
    /// Each row is cyclically shifted left by its offset (mod 4).
    /// The offsets change per round and are derived from the key schedule.
    pub fn shift_rows(&mut self, offsets: &[u8; 7]) {
        // Row 0: no shift (always 0)
        // Rows 1-7: shift by offsets[0..6] respectively
        for row in 1..8 {
            let shift = (offsets[row - 1] % 4) as usize;
            if shift == 0 {
                continue;
            }
            let orig = self.bytes[row];
            for col in 0..4 {
                self.bytes[row][col] = orig[(col + shift) % 4];
            }
        }
    }

    /// Apply inverse ShiftRows (cyclic right shift).
    pub fn inv_shift_rows(&mut self, offsets: &[u8; 7]) {
        for row in 1..8 {
            let shift = (offsets[row - 1] % 4) as usize;
            if shift == 0 {
                continue;
            }
            let orig = self.bytes[row];
            for col in 0..4 {
                self.bytes[row][(col + shift) % 4] = orig[col];
            }
        }
    }

    /// Apply MixColumns to all 4 columns.
    ///
    /// Each 8-byte column is multiplied by the 8x8 MDS matrix over GF(2^8).
    pub fn mix_columns(&mut self) {
        for col in 0..4 {
            let mut column = [0u8; 8];
            for row in 0..8 {
                column[row] = self.bytes[row][col];
            }
            mds::mix_column(&mut column);
            for row in 0..8 {
                self.bytes[row][col] = column[row];
            }
        }
    }

    /// Apply inverse MixColumns.
    pub fn inv_mix_columns(&mut self) {
        for col in 0..4 {
            let mut column = [0u8; 8];
            for row in 0..8 {
                column[row] = self.bytes[row][col];
            }
            mds::inv_mix_column(&mut column);
            for row in 0..8 {
                self.bytes[row][col] = column[row];
            }
        }
    }

    /// RotateState: transpose the 32-byte state viewed as a 4x8 matrix
    /// into an 8x4 matrix.
    ///
    /// This provides cross-column diffusion that the standard SPN structure
    /// would otherwise miss. The 32 bytes are reinterpreted as a 4-row x
    /// 8-column matrix and transposed into the 8-row x 4-column storage layout,
    /// so bytes that shared a column now share a row and vice versa.
    pub fn rotate_state(&mut self) {
        let orig_flat = self.to_block();
        let mut new_flat = [0u8; 32];
        // Transpose 4x8 -> 8x4: new[row][col] = old[col][row]
        // new flat index = row*4 + col, old flat index = col*8 + row
        for row in 0..8 {
            for col in 0..4 {
                new_flat[row * 4 + col] = orig_flat[col * 8 + row];
            }
        }
        *self = State::from_block(&new_flat);
    }

    /// Inverse RotateState: transpose the 8x4 state back into a 4x8 matrix.
    pub fn inv_rotate_state(&mut self) {
        let orig_flat = self.to_block();
        let mut new_flat = [0u8; 32];
        // Transpose 8x4 -> 4x8: new[r][c] = old[c][r]
        // new flat index = r*8 + c, old flat index = c*4 + r
        for r in 0..4 {
            for c in 0..8 {
                new_flat[r * 8 + c] = orig_flat[c * 4 + r];
            }
        }
        *self = State::from_block(&new_flat);
    }

    /// AddRoundKey: XOR the 32-byte round key into the state.
    pub fn add_round_key(&mut self, round_key: &[u8; 32]) {
        for row in 0..8 {
            for col in 0..4 {
                self.bytes[row][col] ^= round_key[row * 4 + col];
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_roundtrip() {
        let block = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let state = State::from_block(&block);
        assert_eq!(state.to_block(), block);
    }

    #[test]
    fn test_rotate_state_roundtrip() {
        let block = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut state = State::from_block(&block);
        let original = state.to_block();
        state.rotate_state();
        // Should have changed
        assert_ne!(state.to_block(), original);
        state.inv_rotate_state();
        assert_eq!(state.to_block(), original);
    }

    #[test]
    fn test_shift_rows_roundtrip() {
        let offsets = [1, 2, 3, 1, 2, 3, 1]; // Various shifts
        let block = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let mut state = State::from_block(&block);
        state.shift_rows(&offsets);
        state.inv_shift_rows(&offsets);
        assert_eq!(state.to_block(), block);
    }
}
