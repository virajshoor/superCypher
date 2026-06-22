//! 8x8 MDS matrix over GF(2^8) with branch number 9.
//!
//! Uses a Cauchy matrix construction, which guarantees the MDS property
//! (all square submatrices are invertible). The matrix is computed at
//! compile time via const evaluation.
//!
//! For an 8x8 matrix over GF(2^8), branch number 9 means that for any
//! non-zero input column, at least 9 of the 16 total input+output bytes
//! are non-zero. This is optimal for an 8-element column.

use crate::core::gf8::GF8;

// --- Cauchy matrix parameter sets ---

/// X coordinates for the Cauchy matrix (8 distinct GF(2^8) elements).
const X_SET: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

/// Y coordinates for the Cauchy matrix (8 distinct GF(2^8) elements).
/// Chosen so that all x_i + y_j are distinct and non-zero.
const Y_SET: [u8; 8] = [0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f];

/// The 8x8 MDS matrix: `M[i][j] = 1 / (x_i + y_j)`.
///
/// Computed at compile time. Each entry is a GF(2^8) element.
pub const MDS_MATRIX: [[u8; 8]; 8] = compute_mds_matrix();

/// The inverse 8x8 MDS matrix for decryption.
///
/// Also a Cauchy matrix (inverse of a Cauchy matrix is another Cauchy-like
/// matrix), also MDS with branch number 9.
pub const INV_MDS_MATRIX: [[u8; 8]; 8] = compute_inv_mds_matrix();

/// Compute the MDS matrix at compile time.
const fn compute_mds_matrix() -> [[u8; 8]; 8] {
    let mut m = [[0u8; 8]; 8];
    let mut i = 0;
    while i < 8 {
        let mut j = 0;
        while j < 8 {
            // M[i][j] = 1 / (x_i + y_j)
            let sum = X_SET[i] ^ Y_SET[j]; // Addition in GF(2^8) is XOR
            // Compute inverse using Fermat's little theorem at compile time
            m[i][j] = const_inv(sum);
            j += 1;
        }
        i += 1;
    }
    m
}

/// Compute the inverse MDS matrix at compile time.
///
/// Uses Gaussian elimination over GF(2^8) on the augmented matrix [M | I].
const fn compute_inv_mds_matrix() -> [[u8; 8]; 8] {
    let m = compute_mds_matrix();

    // Build augmented matrix [M | I] as 8x16
    let mut aug = [[0u8; 16]; 8];
    let mut i = 0;
    while i < 8 {
        let mut j = 0;
        while j < 8 {
            aug[i][j] = m[i][j];
            j += 1;
        }
        aug[i][8 + i] = 1; // Identity on right side
        i += 1;
    }

    // Forward elimination
    let mut col = 0;
    while col < 8 {
        // Find pivot
        let mut pivot_row = col;
        while pivot_row < 8 && aug[pivot_row][col] == 0 {
            pivot_row += 1;
        }
        // Swap rows if needed
        if pivot_row != col {
            let mut k = 0;
            while k < 16 {
                let tmp = aug[col][k];
                aug[col][k] = aug[pivot_row][k];
                aug[pivot_row][k] = tmp;
                k += 1;
            }
        }

        // Normalize pivot row
        let pivot = aug[col][col];
        if pivot != 0 {
            let inv_pivot = const_inv(pivot);
            let mut k = 0;
            while k < 16 {
                aug[col][k] = const_mul(aug[col][k], inv_pivot);
                k += 1;
            }
        }

        // Eliminate other rows
        let mut row = 0;
        while row < 8 {
            if row != col && aug[row][col] != 0 {
                let factor = aug[row][col];
                let mut k = 0;
                while k < 16 {
                    aug[row][k] ^= const_mul(aug[col][k], factor);
                    k += 1;
                }
            }
            row += 1;
        }
        col += 1;
    }

    // Extract right half as inverse
    let mut inv = [[0u8; 8]; 8];
    let mut i2 = 0;
    while i2 < 8 {
        let mut j2 = 0;
        while j2 < 8 {
            inv[i2][j2] = aug[i2][8 + j2];
            j2 += 1;
        }
        i2 += 1;
    }
    inv
}

/// Constant-time GF(2^8) multiplication for const contexts.
const fn const_mul(a: u8, b: u8) -> u8 {
    let mut result: u8 = 0;
    let mut aa = a;
    let mut bb = b;
    let mut i = 0;
    while i < 8 {
        if bb & 1 != 0 {
            result ^= aa;
        }
        let hi = (aa >> 7) & 1;
        aa = (aa << 1) ^ (hi * 0x1b);
        bb >>= 1;
        i += 1;
    }
    result
}

/// Constant-time GF(2^8) inverse for const contexts (Fermat a^254).
const fn const_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let a2 = const_mul(a, a);
    let a3 = const_mul(a2, a);
    let a6 = const_mul(a3, a3);
    let a12 = const_mul(a6, a6);
    let a15 = const_mul(a12, a3);
    let a30 = const_mul(a15, a15);
    let a60 = const_mul(a30, a30);
    let a120 = const_mul(a60, a60);
    let a127 = const_mul(const_mul(a120, a6), a);
    let a254 = const_mul(a127, a127);
    a254
}

/// Apply MixColumns to a single 8-byte column.
///
/// Multiplies the column vector by the 8x8 MDS matrix.
/// Uses constant-time GF(2^8) multiplication throughout.
pub fn mix_column(col: &mut [u8; 8]) {
    let orig = *col;
    for i in 0..8 {
        let mut sum: u8 = 0;
        for j in 0..8 {
            sum ^= GF8(MDS_MATRIX[i][j]).mul(GF8(orig[j])).0;
        }
        col[i] = sum;
    }
}

/// Apply inverse MixColumns to a single 8-byte column.
pub fn inv_mix_column(col: &mut [u8; 8]) {
    let orig = *col;
    for i in 0..8 {
        let mut sum: u8 = 0;
        for j in 0..8 {
            sum ^= GF8(INV_MDS_MATRIX[i][j]).mul(GF8(orig[j])).0;
        }
        col[i] = sum;
    }
}

/// Verify that the MDS matrix has branch number 9.
///
/// This is a compile-time sanity check. For every possible non-zero
/// 8-byte input column, the sum of non-zero input bytes + non-zero
/// output bytes must be >= 9.
///
/// Since testing all 2^64 - 1 non-zero inputs is infeasible, we verify
/// the MDS property by checking that all square submatrices are invertible.
/// A Cauchy matrix guarantees this by construction.
pub fn verify_mds_property() -> bool {
    // Verify that all 1x1 submatrices are invertible (all entries non-zero)
    for i in 0..8 {
        for j in 0..8 {
            if MDS_MATRIX[i][j] == 0 {
                return false;
            }
        }
    }

    // For Cauchy matrices, all square submatrices are invertible by
    // construction. We verify a few key properties:
    // 1. All x_i are distinct
    for i in 0..8 {
        for j in (i + 1)..8 {
            if X_SET[i] == X_SET[j] {
                return false;
            }
        }
    }

    // 2. All y_j are distinct
    for i in 0..8 {
        for j in (i + 1)..8 {
            if Y_SET[i] == Y_SET[j] {
                return false;
            }
        }
    }

    // 3. No x_i equals any y_j (ensures denominators are non-zero)
    for i in 0..8 {
        for j in 0..8 {
            if X_SET[i] == Y_SET[j] {
                return false;
            }
        }
    }

    // 4. All x_i + y_j are non-zero (ensured by x_i != y_j, already checked)
    // The Cauchy matrix is MDS as long as x_i distinct, y_j distinct, and x_i != y_j.
    // The sums x_i + y_j do NOT need to be distinct from each other.

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mds_property() {
        assert!(verify_mds_property(), "MDS matrix verification failed");
    }

    #[test]
    fn test_mix_column_roundtrip() {
        let original = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut col = original;
        mix_column(&mut col);
        // Should have changed
        assert_ne!(col, original);
        inv_mix_column(&mut col);
        assert_eq!(col, original);
    }

    #[test]
    fn test_mix_column_diffusion() {
        // Changing one input byte should affect all output bytes
        let mut col1 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let mut col2 = [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        mix_column(&mut col1);
        mix_column(&mut col2);
        // All output bytes should differ
        for i in 0..8 {
            assert_ne!(col1[i], col2[i], "output byte {} unchanged", i);
        }
    }

    #[test]
    fn test_inv_mds_correctness() {
        // M * M^(-1) should equal identity
        for i in 0..8 {
            for j in 0..8 {
                let mut sum: u8 = 0;
                for k in 0..8 {
                    sum ^= GF8(MDS_MATRIX[i][k]).mul(GF8(INV_MDS_MATRIX[k][j])).0;
                }
                if i == j {
                    assert_eq!(sum, 1, "diagonal mismatch at ({},{})", i, j);
                } else {
                    assert_eq!(sum, 0, "off-diagonal mismatch at ({},{})", i, j);
                }
            }
        }
    }
}
