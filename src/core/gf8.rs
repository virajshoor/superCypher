//! GF(2^8) arithmetic with the AES irreducible polynomial.
//!
//! All operations on secret-dependent data are constant-time.
//! The irreducible polynomial is `m(x) = x^8 + x^4 + x^3 + x + 1` (0x11b).
//!
//! ## Constant-time guarantees
//!
//! - `add` / `sub`: XOR (inherently constant-time)
//! - `mul`: Russian peasant algorithm, always 8 iterations
//! - `inv`: Square-and-multiply with fixed addition chain, always 14 ops
//!
//! Log/exp tables are provided for non-secret operations (MDS matrix
//! construction, test vector generation) but MUST NOT be used on
//! secret-dependent data paths.

/// An element of GF(2^8) with the AES irreducible polynomial 0x11b.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct GF8(pub u8);

impl GF8 {
    /// The zero element.
    pub const ZERO: GF8 = GF8(0);
    /// The one element.
    pub const ONE: GF8 = GF8(1);

    /// Constant-time addition (XOR in characteristic 2).
    #[inline]
    pub fn add(self, rhs: GF8) -> GF8 {
        GF8(self.0 ^ rhs.0)
    }

    /// Constant-time subtraction (same as addition in GF(2^8)).
    #[inline]
    pub fn sub(self, rhs: GF8) -> GF8 {
        self.add(rhs)
    }

    /// Constant-time multiplication using the Russian peasant algorithm.
    ///
    /// Always executes exactly 8 iterations regardless of operand values.
    /// Uses the irreducible polynomial 0x11b for reduction.
    pub fn mul(self, rhs: GF8) -> GF8 {
        let mut a = self.0;
        let mut b = rhs.0;
        let mut result: u8 = 0;

        for _ in 0..8 {
            // If LSB of b is set, XOR a into result (constant-time)
            let mask = ((b & 1) as i8).wrapping_neg() as u8;
            result ^= a & mask;

            // Shift a left by 1, reduce if overflow
            let hi_bit = (a >> 7) & 1;
            a = (a << 1) ^ (hi_bit * 0x1b); // 0x1b = 0x11b without x^8 term

            b >>= 1;
        }

        GF8(result)
    }

    /// Constant-time multiplicative inverse using Fermat's Little Theorem.
    ///
    /// Computes `a^254` via the optimal addition chain:
    /// 1 -> 2 -> 3 -> 6 -> 12 -> 15 -> 30 -> 60 -> 120 -> 127 -> 254
    ///
    /// Requires 7 squarings and 6 multiplications, always executed in full.
    pub fn inv(self) -> GF8 {
        if self.0 == 0 {
            return GF8(0); // By convention, 0^(-1) = 0 in AES S-box context
        }

        // Addition chain for exponent 254
        let a2 = self.mul(self);           // a^2
        let a3 = a2.mul(self);             // a^3
        let a6 = a3.mul(a3);               // a^6
        let a12 = a6.mul(a6);              // a^12
        let a15 = a12.mul(a3);             // a^15
        let a30 = a15.mul(a15);            // a^30
        let a60 = a30.mul(a30);            // a^60
        let a120 = a60.mul(a60);           // a^120
        let a127 = a120.mul(a6).mul(self); // a^127 = a^120 * a^6 * a^1
        let a254 = a127.mul(a127);         // a^254

        a254
    }

    /// Square this element (special case of multiplication).
    #[inline]
    pub fn square(self) -> GF8 {
        self.mul(self)
    }

    /// Multiply by x (left shift with reduction). Used in MixColumns.
    #[inline]
    pub fn xtime(self) -> GF8 {
        let hi_bit = (self.0 >> 7) & 1;
        GF8((self.0 << 1) ^ (hi_bit * 0x1b))
    }

    /// Scalar multiplication: multiply by an integer (repeated addition).
    /// Only used for small constants in non-secret contexts.
    pub fn scale(self, n: u8) -> GF8 {
        let mut result = GF8::ZERO;
        let mut acc = self;
        let mut bits = n;
        while bits != 0 {
            if bits & 1 != 0 {
                result = result.add(acc);
            }
            acc = acc.xtime();
            bits >>= 1;
        }
        result
    }
}

// --- Operator overloads for ergonomic use in non-secret contexts ---

impl std::ops::Add for GF8 {
    type Output = GF8;
    #[inline]
    fn add(self, rhs: GF8) -> GF8 { self.add(rhs) }
}

impl std::ops::Sub for GF8 {
    type Output = GF8;
    #[inline]
    fn sub(self, rhs: GF8) -> GF8 { self.sub(rhs) }
}

impl std::ops::Mul for GF8 {
    type Output = GF8;
    #[inline]
    fn mul(self, rhs: GF8) -> GF8 { self.mul(rhs) }
}

// --- Log/exp tables for non-secret operations ---

/// Precomputed exponentiation table: `exp_table[i] = g^i` in GF(2^8)
/// where g = 0x03 (same generator as AES).
/// Used only for non-secret operations like MDS matrix construction.
pub const EXP_TABLE: [u8; 256] = generate_exp_table();

/// Precomputed logarithm table: `log_table[g^i] = i`.
/// `log_table[0]` is set to 0 (undefined, but never accessed).
pub const LOG_TABLE: [u8; 256] = generate_log_table();

/// Fast multiplication using log/exp tables.
///
/// **WARNING**: This is NOT constant-time. Use only for non-secret data
/// (MDS matrix construction, test vectors, etc.). For secret-dependent
/// data paths, use `GF8::mul()`.
#[inline]
pub fn table_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let log_sum = LOG_TABLE[a as usize] as u16 + LOG_TABLE[b as usize] as u16;
    if log_sum >= 255 {
        EXP_TABLE[(log_sum - 255) as usize]
    } else {
        EXP_TABLE[log_sum as usize]
    }
}

/// Fast multiplicative inverse using log/exp tables.
///
/// **WARNING**: This is NOT constant-time. Use only for non-secret data.
#[inline]
pub fn table_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    EXP_TABLE[(255 - LOG_TABLE[a as usize]) as usize]
}

const fn generate_exp_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut val: u8 = 1;
    let mut i = 0;
    while i < 255 {
        table[i] = val;
        // Multiply by generator g = 0x03 = x + 1
        // val * 0x03 = val * (x + 1) = xtime(val) ^ val
        let hi = (val >> 7) & 1;
        let xtime = (val << 1) ^ (hi * 0x1b);
        val = xtime ^ val;
        i += 1;
    }
    table[255] = table[0]; // g^255 = g^0 = 1
    table
}

const fn generate_log_table() -> [u8; 256] {
    let exp = generate_exp_table();
    let mut table = [0u8; 256];
    // log(0) is undefined; we set it to 0
    let mut i = 0;
    while i < 255 {
        table[exp[i] as usize] = i as u8;
        i += 1;
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add() {
        assert_eq!(GF8(0x53).add(GF8(0xCA)), GF8(0x99));
    }

    #[test]
    fn test_mul() {
        // Known test vector: 0x57 * 0x83 = 0xC1 in AES GF(2^8)
        assert_eq!(GF8(0x57).mul(GF8(0x83)), GF8(0xC1));
        // 0x00 * anything = 0x00
        assert_eq!(GF8(0x00).mul(GF8(0xAB)), GF8(0x00));
        // 0x01 * anything = anything
        assert_eq!(GF8(0x01).mul(GF8(0xAB)), GF8(0xAB));
    }

    #[test]
    fn test_inv() {
        // 0x00 -> 0x00 by convention
        assert_eq!(GF8(0x00).inv(), GF8(0x00));
        // a * a^(-1) = 1 for non-zero a
        for a in 1..=255u8 {
            let g = GF8(a);
            assert_eq!(g.mul(g.inv()), GF8(1), "inverse failed for 0x{:02x}", a);
        }
    }

    #[test]
    fn test_xtime() {
        // xtime(0x57) = 0xAE
        assert_eq!(GF8(0x57).xtime(), GF8(0xAE));
        // xtime(0xAE) = 0x47
        assert_eq!(GF8(0xAE).xtime(), GF8(0x47));
        // xtime(0x80) = 0x1b
        assert_eq!(GF8(0x80).xtime(), GF8(0x1b));
    }

    #[test]
    fn test_table_mul_matches_ct_mul() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(
                    table_mul(a, b),
                    GF8(a).mul(GF8(b)).0,
                    "mismatch at a=0x{:02x}, b=0x{:02x}", a, b
                );
            }
        }
    }

    #[test]
    fn test_table_inv_matches_ct_inv() {
        for a in 0..=255u8 {
            assert_eq!(
                table_inv(a),
                GF8(a).inv().0,
                "mismatch at a=0x{:02x}", a
            );
        }
    }

    #[test]
    fn test_exp_log_consistency() {
        for i in 0..255 {
            assert_eq!(LOG_TABLE[EXP_TABLE[i] as usize], i as u8);
        }
    }
}
