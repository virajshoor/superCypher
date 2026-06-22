//! Number Theoretic Transform (NTT) for polynomial multiplication.
//!
//! Implements a standard cyclic NTT over Z_q with q = 3329 and a primitive
//! 256th root of unity zeta = 17 (zeta^256 = 1 mod q). This provides
//! *cyclic* convolution (mod X^N - 1).
//!
//! ## Note on negacyclic multiplication
//!
//! Polynomial multiplication in Z_q[X]/(X^256 + 1) requires *negacyclic*
//! convolution. Since q = 3329 has multiplicative group order 3328 = 2^8 * 13,
//! there is no primitive 512th root of unity, so a full negacyclic NTT (as
//! used by Kyber's incomplete NTT) is not directly available with these
//! parameters. The KEM therefore uses schoolbook negacyclic multiplication
//! (see `poly::Poly::mul`) for correctness, while this module provides a
//! correct cyclic NTT implemented as a direct DFT for clarity.
//!
//! ## Implementation
//!
//! Direct O(N^2) DFT/IDFT. Simple and unambiguously correct; N = 256 keeps
//! the cost modest. A butterfly-based O(N log N) version can replace this
//! for production performance.

use crate::kem::params::*;

/// Forward cyclic NTT (direct DFT) on a single polynomial (in-place).
///
/// Computes A_k = sum_{j=0}^{N-1} a_j * zeta^(j*k) mod q for k = 0..N-1.
pub fn ntt_forward(coeffs: &mut [u16; N]) {
    let original = *coeffs;
    for k in 0..N {
        let mut sum: u32 = 0;
        for j in 0..N {
            // zeta^(j*k mod N) in standard form
            let exp = ((j * k) % N) as u32;
            // NTT_ZETAS[e] = mont(zeta^e); convert to standard via from_mont
            let zeta_pow = from_mont(NTT_ZETAS[exp as usize]);
            let term = ((original[j] as u32) * zeta_pow as u32) % (Q as u32);
            sum = (sum + term) % (Q as u32);
        }
        coeffs[k] = sum as u16;
    }
}

/// Inverse cyclic NTT (direct IDFT) on a single polynomial (in-place).
///
/// Computes a_j = N^(-1) * sum_{k=0}^{N-1} A_k * zeta^(-j*k) mod q.
pub fn ntt_inverse(coeffs: &mut [u16; N]) {
    let original = *coeffs;
    for j in 0..N {
        let mut sum: u32 = 0;
        for k in 0..N {
            let exp = ((j * k) % N) as u32;
            let zeta_inv_pow = from_mont(NTT_INV_ZETAS[exp as usize]);
            let term = ((original[k] as u32) * zeta_inv_pow as u32) % (Q as u32);
            sum = (sum + term) % (Q as u32);
        }
        // Scale by N^(-1)
        let scaled = ((sum as u64) * (INV_N as u64) % (Q as u64)) as u16;
        coeffs[j] = scaled;
    }
}

/// Multiply two polynomials already in NTT domain (point-wise).
pub fn ntt_pointwise_mul(a: &[u16; N], b: &[u16; N]) -> [u16; N] {
    let mut result = [0u16; N];
    for i in 0..N {
        result[i] = (((a[i] as u32) * (b[i] as u32)) % (Q as u32)) as u16;
    }
    result
}

/// Full cyclic polynomial multiplication using NTT (mod X^N - 1).
///
/// Note: this computes *cyclic* convolution, NOT negacyclic. For
/// multiplication in Z_q[X]/(X^N + 1), use `poly::Poly::mul` instead.
pub fn poly_mul_ntt_cyclic(a: &[u16; N], b: &[u16; N]) -> [u16; N] {
    let mut a_ntt = *a;
    let mut b_ntt = *b;
    ntt_forward(&mut a_ntt);
    ntt_forward(&mut b_ntt);
    let mut c_ntt = ntt_pointwise_mul(&a_ntt, &b_ntt);
    ntt_inverse(&mut c_ntt);
    c_ntt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntt_roundtrip() {
        let mut coeffs = [0u16; N];
        for i in 0..N {
            coeffs[i] = (i as u16 * 13 + 7) % Q;
        }
        let original = coeffs;

        ntt_forward(&mut coeffs);
        assert_ne!(coeffs, original, "NTT should change coefficients");

        ntt_inverse(&mut coeffs);
        assert_eq!(coeffs, original, "NTT roundtrip should recover original");
    }

    #[test]
    fn test_ntt_mul_matches_schoolbook_cyclic() {
        // Cyclic convolution mod X^N - 1
        let mut a = [0u16; N];
        let mut b = [0u16; N];
        for i in 0..10 {
            a[i] = (i as u16 + 1) % Q;
            b[i] = ((i as u16 + 1) * 3) % Q;
        }

        let c_via_ntt = poly_mul_ntt_cyclic(&a, &b);

        // Schoolbook cyclic convolution (mod X^N - 1): wrap-around adds
        let mut c_school = [0u16; N];
        for i in 0..N {
            for j in 0..N {
                let idx = (i + j) % N;
                let prod = ((a[i] as u32 * b[j] as u32) % (Q as u32)) as u16;
                c_school[idx] = add_mod_q(c_school[idx], prod);
            }
        }

        assert_eq!(c_via_ntt, c_school, "NTT cyclic convolution mismatch");
    }
}