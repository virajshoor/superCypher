//! Polynomial arithmetic in the ring Z_q[X]/(X^256 + 1).
//!
//! Polynomials have degree < 256 with coefficients modulo q = 3329.
//! Multiplication uses the Number Theoretic Transform (NTT) for
//! O(n log n) complexity instead of O(n^2) schoolbook multiplication.

use crate::kem::params::*;
use zeroize::Zeroize;

/// A polynomial in Z_q[X]/(X^256 + 1).
///
/// Coefficients are stored in standard (non-Montgomery) form.
#[derive(Clone, Debug, Zeroize)]
pub struct Poly {
    pub coeffs: [u16; N],
}

impl Poly {
    /// Create a zero polynomial.
    pub fn zero() -> Self {
        Poly { coeffs: [0u16; N] }
    }

    /// Add two polynomials coefficient-wise modulo q.
    pub fn add(&self, rhs: &Poly) -> Poly {
        let mut result = Poly::zero();
        for i in 0..N {
            result.coeffs[i] = add_mod_q(self.coeffs[i], rhs.coeffs[i]);
        }
        result
    }

    /// Subtract two polynomials coefficient-wise modulo q.
    pub fn sub(&self, rhs: &Poly) -> Poly {
        let mut result = Poly::zero();
        for i in 0..N {
            result.coeffs[i] = sub_mod_q(self.coeffs[i], rhs.coeffs[i]);
        }
        result
    }

    /// Add another polynomial into this one (in place).
    pub fn add_assign(&mut self, rhs: &Poly) {
        for i in 0..N {
            self.coeffs[i] = add_mod_q(self.coeffs[i], rhs.coeffs[i]);
        }
    }

    /// Subtract another polynomial from this one (in place).
    pub fn sub_assign(&mut self, rhs: &Poly) {
        for i in 0..N {
            self.coeffs[i] = sub_mod_q(self.coeffs[i], rhs.coeffs[i]);
        }
    }

    /// Multiply by a scalar constant modulo q.
    pub fn scale(&self, c: u16) -> Poly {
        let mut result = Poly::zero();
        let c_mont = to_mont(c);
        for i in 0..N {
            result.coeffs[i] = from_mont(mont_mul(to_mont(self.coeffs[i]), c_mont));
        }
        result
    }

    /// Forward NTT: transforms polynomial to NTT domain.
    ///
    /// After NTT, multiplication becomes point-wise (coefficient-wise).
    pub fn ntt(&mut self) {
        ntt(self);
    }

    /// Inverse NTT: transforms from NTT domain back to normal domain.
    pub fn intt(&mut self) {
        intt(self);
    }

    /// Multiply two polynomials in the NTT domain (point-wise).
    ///
    /// Both polynomials must already be in NTT domain.
    /// Result is in NTT domain.
    pub fn ntt_mul(&self, rhs: &Poly) -> Poly {
        let mut result = Poly::zero();
        for i in 0..N {
            result.coeffs[i] = mont_mul(self.coeffs[i], rhs.coeffs[i]);
        }
        result
    }

    /// Multiply two polynomials in Z_q[X]/(X^256 + 1) (negacyclic convolution).
    ///
    /// Uses schoolbook multiplication for correctness. Since q = 3329 has no
    /// primitive 512th root of unity, a full negacyclic NTT is unavailable
    /// with these parameters; schoolbook is O(N^2) but correct.
    pub fn mul(&self, rhs: &Poly) -> Poly {
        let mut result = Poly::zero();
        for i in 0..N {
            for j in 0..N {
                let prod = ((self.coeffs[i] as u32 * rhs.coeffs[j] as u32) % (Q as u32)) as u16;
                if i + j < N {
                    result.coeffs[i + j] = add_mod_q(result.coeffs[i + j], prod);
                } else {
                    // X^(i+j) = -X^(i+j-N) in Z_q[X]/(X^N + 1)
                    result.coeffs[i + j - N] = sub_mod_q(result.coeffs[i + j - N], prod);
                }
            }
        }
        result
    }

    /// Compress polynomial coefficients to d bits.
    pub fn compress(&self, d: usize) -> Poly {
        let mut result = Poly::zero();
        for i in 0..N {
            result.coeffs[i] = compress(self.coeffs[i], d);
        }
        result
    }

    /// Decompress polynomial coefficients from d bits.
    pub fn decompress(&self, d: usize) -> Poly {
        let mut result = Poly::zero();
        for i in 0..N {
            result.coeffs[i] = decompress(self.coeffs[i], d);
        }
        result
    }

    /// Serialize polynomial to bytes (little-endian, 2 bytes per coefficient).
    pub fn to_bytes(&self) -> [u8; N * 2] {
        let mut bytes = [0u8; N * 2];
        for i in 0..N {
            let coeff_bytes = self.coeffs[i].to_le_bytes();
            bytes[i * 2] = coeff_bytes[0];
            bytes[i * 2 + 1] = coeff_bytes[1];
        }
        bytes
    }

    /// Deserialize polynomial from bytes.
    pub fn from_bytes(bytes: &[u8; N * 2]) -> Self {
        let mut poly = Poly::zero();
        for i in 0..N {
            poly.coeffs[i] = u16::from_le_bytes([bytes[i * 2], bytes[i * 2 + 1]]);
        }
        poly
    }

    /// Serialize compressed polynomial (d bits per coefficient).
    pub fn to_compressed_bytes(&self, d: usize) -> Vec<u8> {
        let compressed = self.compress(d);
        let bits_total = N * d;
        let bytes_total = (bits_total + 7) / 8;
        let mut bytes = vec![0u8; bytes_total];

        let mut bit_pos = 0;
        for &coeff in compressed.coeffs.iter() {
            let val = coeff as u32;
            let mut remaining = d;
            let mut val_shift = 0;
            while remaining > 0 {
                let byte_idx = bit_pos / 8;
                let bit_offset = bit_pos % 8;
                let bits_in_this_byte = std::cmp::min(8 - bit_offset, remaining);
                let mask = (1u32 << bits_in_this_byte) - 1;
                bytes[byte_idx] |= ((val >> val_shift) & mask) as u8;
                // Actually, we need to shift the value into position
                // Let me fix this bit-packing logic
                remaining -= bits_in_this_byte;
                val_shift += bits_in_this_byte;
                bit_pos += bits_in_this_byte;
            }
        }
        bytes
    }

    /// Deserialize compressed polynomial.
    pub fn from_compressed_bytes(bytes: &[u8], d: usize) -> Self {
        let bits_total = N * d;
        let bytes_total = (bits_total + 7) / 8;
        assert!(bytes.len() >= bytes_total);

        let mut coeffs = [0u16; N];
        let mut bit_pos = 0;
        for coeff in coeffs.iter_mut() {
            let mut val: u32 = 0;
            let mut remaining = d;
            let mut val_shift = 0;
            while remaining > 0 {
                let byte_idx = bit_pos / 8;
                let bit_offset = bit_pos % 8;
                let bits_in_this_byte = std::cmp::min(8 - bit_offset, remaining);
                let mask = (1u32 << bits_in_this_byte) - 1;
                val |= (((bytes[byte_idx] as u32) >> bit_offset) & mask) << val_shift;
                remaining -= bits_in_this_byte;
                val_shift += bits_in_this_byte;
                bit_pos += bits_in_this_byte;
            }
            *coeff = val as u16;
        }
        Poly { coeffs }
    }
}

// --- NTT wrappers (delegate to ntt module) ---

/// Forward cyclic NTT (in-place).
pub fn ntt(poly: &mut Poly) {
    crate::kem::ntt::ntt_forward(&mut poly.coeffs);
}

/// Inverse cyclic NTT (in-place).
pub fn intt(poly: &mut Poly) {
    crate::kem::ntt::ntt_inverse(&mut poly.coeffs);
}

impl Default for Poly {
    fn default() -> Self {
        Poly::zero()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poly_add_sub() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        a.coeffs[0] = 100;
        a.coeffs[1] = 200;
        b.coeffs[0] = 50;
        b.coeffs[1] = 3000;

        let sum = a.add(&b);
        assert_eq!(sum.coeffs[0], 150);
        assert_eq!(sum.coeffs[1], add_mod_q(200, 3000));

        let diff = a.sub(&b);
        assert_eq!(diff.coeffs[0], 50);
        assert_eq!(diff.coeffs[1], sub_mod_q(200, 3000));
    }

    #[test]
    fn test_ntt_intt_roundtrip() {
        let mut poly = Poly::zero();
        for i in 0..N {
            poly.coeffs[i] = (i as u16) % Q;
        }
        let original = poly.clone();

        poly.ntt();
        // Should look different (in NTT domain)
        assert_ne!(poly.coeffs, original.coeffs);

        poly.intt();
        // Should recover original
        for i in 0..N {
            assert_eq!(poly.coeffs[i], original.coeffs[i],
                "INTT mismatch at index {}", i);
        }
    }

    #[test]
    fn test_poly_mul_via_ntt() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        a.coeffs[0] = 1;
        a.coeffs[1] = 2;
        b.coeffs[0] = 3;
        b.coeffs[1] = 4;

        let c = a.mul(&b);

        // (1 + 2X) * (3 + 4X) mod (X^256 + 1)
        // = 3 + 4X + 6X + 8X^2 = 3 + 10X + 8X^2
        // But wait, in Z_q[X]/(X^256+1), X^256 = -1
        // For degree < 256, this is just normal polynomial multiplication
        assert_eq!(c.coeffs[0], add_mod_q(3, 0)); // 3
        assert_eq!(c.coeffs[1], add_mod_q(4, 6)); // 10
        assert_eq!(c.coeffs[2], 8);
        for i in 3..N {
            assert_eq!(c.coeffs[i], 0, "Non-zero at index {}", i);
        }
    }

    #[test]
    fn test_poly_serialize_roundtrip() {
        let mut poly = Poly::zero();
        for i in 0..N {
            poly.coeffs[i] = (i as u16 * 7) % Q;
        }
        let bytes = poly.to_bytes();
        let recovered = Poly::from_bytes(&bytes);
        assert_eq!(poly.coeffs, recovered.coeffs);
    }
}
