//! Parameters for SuperCypher-KEM (ML-KEM-512-inspired).
//!
//! Based on FIPS 203 (Module-Lattice-based Key Encapsulation Mechanism).
//! Uses Kyber-512-like parameters for NIST Security Level 1 equivalence,
//! with the SuperCypher-512 block cipher providing additional classical security
//! in the hybrid construction.
//!
//! ## Parameters
//!
//! | Parameter | Value | Description |
//! |-----------|-------|-------------|
//! | q | 3329 | Modulus (prime) |
//! | n | 256 | Polynomial ring degree |
//! | k | 2 | Module dimension |
//! | eta1 | 3 | Noise parameter (keygen, enc) |
//! | eta2 | 2 | Noise parameter (dec) |
//! | du | 10 | Ciphertext compression bits |
//! | dv | 4 | Shared secret compression bits |
//!
//! ## Sizes
//!
//! | Component | Size (bytes) |
//! |-----------|-------------|
//! | Public key | 800 |
//! | Secret key | 1632 |
//! | Ciphertext | 768 |
//! | Shared secret | 32 |

/// Modulus q = 3329 (prime).
pub const Q: u16 = 3329;

/// Polynomial ring degree n = 256.
pub const N: usize = 256;

/// Module dimension k = 2.
pub const K: usize = 2;

/// Noise parameter eta1 = 3 (for keygen and encryption).
pub const ETA1: usize = 3;

/// Noise parameter eta2 = 2 (for decryption).
pub const ETA2: usize = 2;

/// Compression parameter du = 10 (ciphertext).
pub const DU: usize = 10;

/// Compression parameter dv = 4 (shared secret).
pub const DV: usize = 4;

/// Public key size in bytes.
pub const PUBLIC_KEY_SIZE: usize = 800;

/// Secret key size in bytes.
pub const SECRET_KEY_SIZE: usize = 1632;

/// Ciphertext size in bytes.
pub const CIPHERTEXT_SIZE: usize = 768;

/// Shared secret size in bytes.
pub const SHARED_SECRET_SIZE: usize = 32;

/// Primitive 256-th root of unity modulo q (zeta = 17).
///
/// Used in the Number Theoretic Transform (NTT).
/// zeta^256 = 1 (mod q), and zeta^i != 1 for 0 < i < 256.
pub const ZETA: u16 = 17;

/// Inverse of 256 modulo q: 256^(-1) mod 3329 = 3316.
///
/// Used to scale the inverse NTT.
pub const INV_N: u16 = 3316;

/// Montgomery factor for modular multiplication.
/// R = 2^16 mod q = 65536 mod 3329 = 2285.
pub const MONT_R: u16 = 2285;

/// Montgomery R^2 mod q = (2^16)^2 mod 3329 = 1353.
pub const MONT_R2: u16 = 1353;

/// Inverse of R modulo q: R^(-1) mod 3329 = 169.
pub const MONT_RINV: u16 = 169;

/// Precomputed NTT twiddle factors (powers of zeta in Montgomery form),
/// for exponents 0..256. NTT_ZETAS[i] = mont(zeta^i).
pub const NTT_ZETAS: [u16; 256] = compute_ntt_zetas();

/// Precomputed inverse NTT twiddle factors (powers of zeta^(-1) in Montgomery form),
/// for exponents 0..256. NTT_INV_ZETAS[i] = mont(zeta^(-i)).
pub const NTT_INV_ZETAS: [u16; 256] = compute_ntt_inv_zetas();

/// Compute the NTT twiddle factors at compile time (256 powers).
const fn compute_ntt_zetas() -> [u16; 256] {
    let mut zetas = [0u16; 256];
    let mut z = 1u16; // zeta^0
    let mut i = 0;
    while i < 256 {
        zetas[i] = mont_reduce((z as u32) * (MONT_R2 as u32));
        z = ((z as u32) * (ZETA as u32) % (Q as u32)) as u16;
        i += 1;
    }
    zetas
}

/// Compute the inverse NTT twiddle factors at compile time (256 powers).
const fn compute_ntt_inv_zetas() -> [u16; 256] {
    let zeta_inv = mod_pow(ZETA, Q - 2);
    let mut zetas = [0u16; 256];
    let mut z = 1u16;
    let mut i = 0;
    while i < 256 {
        zetas[i] = mont_reduce((z as u32) * (MONT_R2 as u32));
        z = ((z as u32) * (zeta_inv as u32) % (Q as u32)) as u16;
        i += 1;
    }
    zetas
}

/// Modular exponentiation for const contexts.
const fn mod_pow(base: u16, exp: u16) -> u16 {
    let mut result = 1u32;
    let mut b = base as u32;
    let mut e = exp as u32;
    while e > 0 {
        if e & 1 != 0 {
            result = (result * b) % (Q as u32);
        }
        b = (b * b) % (Q as u32);
        e >>= 1;
    }
    result as u16
}

/// Montgomery reduction: given a 32-bit value, compute a * R^(-1) mod q.
///
/// This is the standard Montgomery reduction algorithm.
#[inline]
pub const fn mont_reduce(a: u32) -> u16 {
    // q = 3329, R = 2^16 = 65536
    // For Montgomery: qinv = -q^(-1) mod R = 3327
    // so that (a + t*q) is divisible by R where t = a * qinv mod R.
    const QINV: u32 = 3327;

    let t = (a.wrapping_mul(QINV)) & 0xFFFF; // t = a * qinv mod R
    let u = (a + t * (Q as u32)) >> 16;      // u = (a + t*q) / R
    let u16 = u as u16;

    // Conditional subtraction
    if u16 >= Q {
        u16 - Q
    } else {
        u16
    }
}

/// Multiply two Montgomery-form values: mont_mul(a, b) = a * b * R^(-1) mod q.
#[inline]
pub fn mont_mul(a: u16, b: u16) -> u16 {
    mont_reduce((a as u32) * (b as u32))
}

/// Convert a standard value to Montgomery form: a * R mod q.
#[inline]
pub fn to_mont(a: u16) -> u16 {
    mont_mul(a, MONT_R2)
}

/// Convert from Montgomery form to standard: a * R^(-1) mod q.
#[inline]
pub fn from_mont(a: u16) -> u16 {
    mont_reduce(a as u32)
}

/// Add two values modulo q (no Montgomery needed for add/sub).
#[inline]
pub fn add_mod_q(a: u16, b: u16) -> u16 {
    let sum = a + b;
    if sum >= Q {
        sum - Q
    } else {
        sum
    }
}

/// Subtract two values modulo q.
#[inline]
pub fn sub_mod_q(a: u16, b: u16) -> u16 {
    if a >= b {
        a - b
    } else {
        a + Q - b
    }
}

/// Compress a value from [0, q) to [0, 2^d).
///
/// compress(x, d) = round((2^d / q) * x) mod 2^d
#[inline]
pub fn compress(x: u16, d: usize) -> u16 {
    let two_d = 1u32 << d;
    let q = Q as u32;
    let x = x as u32;
    (((two_d * x + q / 2) / q) & (two_d - 1)) as u16
}

/// Decompress a value from [0, 2^d) to [0, q).
///
/// decompress(y, d) = round((q / 2^d) * y)
#[inline]
pub fn decompress(y: u16, d: usize) -> u16 {
    let two_d = 1u32 << d;
    let q = Q as u32;
    let y = y as u32;
    ((q * y + two_d / 2) / two_d) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mont_roundtrip() {
        for a in 0..Q {
            let mont = to_mont(a);
            let back = from_mont(mont);
            assert_eq!(back, a, "Montgomery roundtrip failed for {}", a);
        }
    }

    #[test]
    fn test_mont_mul() {
        // (3 * 5) mod 3329 = 15
        let a = to_mont(3);
        let b = to_mont(5);
        let result = from_mont(mont_mul(a, b));
        assert_eq!(result, 15);
    }

    #[test]
    fn test_add_mod_q() {
        // No wrap: 3000 + 300 = 3300 < q
        assert_eq!(add_mod_q(3000, 300), 3300);
        // Wrap case: 3000 + 500 = 3500 >= q, so 3500 - 3329 = 171
        assert_eq!(add_mod_q(3000, 500), 171);
        // Another wrap: 3000 + 1000 = 4000, 4000 - 3329 = 671
        assert_eq!(add_mod_q(3000, 1000), 671);
    }

    #[test]
    fn test_sub_mod_q() {
        assert_eq!(sub_mod_q(500, 300), 200);
        // Wrap case
        assert_eq!(sub_mod_q(300, 500), 300 + Q - 500);
    }

    #[test]
    fn test_compress_decompress() {
        for x in 0..Q {
            let c = compress(x, DU);
            assert!(c < (1 << DU), "Compressed value out of range");
            let d = decompress(c, DU);
            // Decompression is lossy; error bound is ~q/2^d.
            // Use modular distance (wrapping around q) and a generous bound.
            let diff = if d >= x { d - x } else { x - d };
            let diff_wrap = Q - diff;
            let min_diff = std::cmp::min(diff, diff_wrap);
            assert!(min_diff <= (Q as u16) / (1 << DU) + 2,
                "Decompression error too large for x={} (d={}, diff={})", x, d, min_diff);
        }
    }
}
