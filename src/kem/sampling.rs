//! Centered Binomial Distribution (CBD) sampling for ML-KEM.
//!
//! CBD_eta samples noise polynomials from a centered binomial distribution
//! with parameter eta. This is the standard noise distribution used in
//! Kyber/ML-KEM for both key generation and encryption noise.
//!
//! ## CBD_eta(seed)
//!
//! For eta = 2: sample 4 bits, output (b0 + b1 - b2 - b3)
//! For eta = 3: sample 6 bits, output (b0 + b1 + b2 - b3 - b4 - b5)
//!
//! Output range: [-eta, eta], mapped to [0, 2*eta] then centered.

use crate::kem::params::*;
use crate::kem::poly::Poly;
use rand_core::RngCore;

/// Sample a polynomial with coefficients from CBD_eta distribution.
///
/// Uses the provided RNG to generate seed bytes, then expands them
/// into CBD-distributed coefficients.
pub fn cbd_sample(eta: usize, rng: &mut impl RngCore) -> Poly {
    let mut poly = Poly::zero();

    match eta {
        2 => cbd_eta2(&mut poly.coeffs, rng),
        3 => cbd_eta3(&mut poly.coeffs, rng),
        _ => panic!("Unsupported eta value: {}", eta),
    }

    poly
}

/// CBD_eta2: each coefficient from 4 random bits.
///
/// coeff = (b0 + b1 - b2 - b3) mod q
/// Range: [-2, 2], mapped to [q-2, q-1, 0, 1, 2]
fn cbd_eta2(coeffs: &mut [u16; N], rng: &mut impl RngCore) {
    // Need N * 4 bits = 128 bytes of randomness
    let mut bytes = [0u8; 128];
    rng.fill_bytes(&mut bytes);

    for i in 0..N {
        let byte_idx = i / 2;
        let nibble_offset = (i % 2) * 4;
        let bits = (bytes[byte_idx] >> nibble_offset) & 0x0F;

        let b0 = (bits & 1) as u16;
        let b1 = ((bits >> 1) & 1) as u16;
        let b2 = ((bits >> 2) & 1) as u16;
        let b3 = ((bits >> 3) & 1) as u16;

        let val = b0 + b1 + Q - b2 + Q - b3;
        // val is in [Q-2, Q+2], need to reduce mod Q
        coeffs[i] = if val >= Q { val - Q } else { val };
        // Actually: b0+b1-b2-b3 ranges from -2 to 2
        // In mod q: -2 = q-2, -1 = q-1, 0 = 0, 1 = 1, 2 = 2
        // b0+b1+(q-b2)+(q-b3) = b0+b1-b2-b3 + 2q
        // So val mod q = (b0+b1-b2-b3) mod q
        // val >= 2q-2, so val - 2q gives the right answer
        // Wait, let me redo this more carefully.
        // b0+b1 ranges 0..2, b2+b3 ranges 0..2
        // b0+b1-b2-b3 ranges -2..2
        // We compute: b0 + b1 + (Q - b2) + (Q - b3) = b0+b1-b2-b3 + 2Q
        // This is in [2Q-2, 2Q+2]
        // Subtract 2Q: [Q-2, Q+2]
        // If >= Q, subtract Q: final range [0, 4] but centered at 0
        // Actually the standard approach: compute sum, then reduce
        // Let me just do it the simple way:
        // CBD is: (b0 + b1) - (b2 + b3)
        let positive = b0 + b1; // 0..2
        let negative = b2 + b3; // 0..2
        // We want (positive - negative) mod q
        // = positive + (q - negative) mod q
        // But if positive >= negative, result is positive - negative (0..2)
        // If positive < negative, result is q + positive - negative (q-2..q-1)
        if positive >= negative {
            coeffs[i] = positive - negative;
        } else {
            coeffs[i] = Q + positive - negative;
        }
    }
}

/// CBD_eta3: each coefficient from 6 random bits.
///
/// coeff = (b0 + b1 + b2 - b3 - b4 - b5) mod q
/// Range: [-3, 3]
fn cbd_eta3(coeffs: &mut [u16; N], rng: &mut impl RngCore) {
    // Need N * 6 bits = 192 bytes of randomness
    let mut bytes = [0u8; 192];
    rng.fill_bytes(&mut bytes);

    for i in 0..N {
        // Each coefficient uses 6 bits; 4 coefficients per 3 bytes (24 bits)
        let byte_base = (i / 4) * 3;
        let bit_offset = (i % 4) * 6;

        // Combine 3 bytes into a 24-bit value (need up to 24 bits for offset 18)
        let b0 = bytes[byte_base] as u32;
        let b1 = if byte_base + 1 < 192 { bytes[byte_base + 1] as u32 } else { 0 };
        let b2 = if byte_base + 2 < 192 { bytes[byte_base + 2] as u32 } else { 0 };
        let triple = b0 | (b1 << 8) | (b2 << 16);

        let bits = ((triple >> bit_offset) & 0x3F) as u16;

        let b0 = (bits & 1) as u16;
        let b1 = ((bits >> 1) & 1) as u16;
        let b2 = ((bits >> 2) & 1) as u16;
        let b3 = ((bits >> 3) & 1) as u16;
        let b4 = ((bits >> 4) & 1) as u16;
        let b5 = ((bits >> 5) & 1) as u16;

        let positive = b0 + b1 + b2; // 0..3
        let negative = b3 + b4 + b5; // 0..3

        if positive >= negative {
            coeffs[i] = positive - negative;
        } else {
            coeffs[i] = Q + positive - negative;
        }
    }
}

/// Sample a random polynomial with uniformly random coefficients mod q.
pub fn uniform_sample(rng: &mut impl RngCore) -> Poly {
    let mut poly = Poly::zero();
    let mut bytes = [0u8; 3]; // 3 bytes = 24 bits, enough for rejection sampling up to 3329

    for coeff in poly.coeffs.iter_mut() {
        loop {
            rng.fill_bytes(&mut bytes);
            // Use 2 bytes (16 bits) for rejection sampling
            let val = u16::from_le_bytes([bytes[0], bytes[1]]);
            // Reject values >= 3329 (q)
            // 3329 * 19 = 63251, so we reject val >= 63251
            // Actually, simpler: just use rejection sampling with 2 bytes
            // Accept if val < q, otherwise try again
            // But this is biased for val >= 65536 - (65536 % q)
            // 65536 % 3329 = 2285, so we reject val >= 65536 - 2285 = 63251
            if val < 63251 {
                *coeff = val % Q;
                break;
            }
        }
    }

    poly
}

#[cfg(test)]
mod tests {
    use super::*;
    // Use a simple deterministic RNG for tests
    struct TestRng(u64);
    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 32) as u32
        }
        fn next_u64(&mut self) -> u64 {
            let lo = self.next_u32() as u64;
            let hi = self.next_u32() as u64;
            (hi << 32) | lo
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(4) {
                let val = self.next_u32();
                let len = chunk.len();
                chunk.copy_from_slice(&val.to_le_bytes()[..len]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    #[test]
    fn test_cbd_eta2_range() {
        let mut rng = TestRng(12345);
        let poly = cbd_sample(2, &mut rng);
        for &coeff in poly.coeffs.iter() {
            // Should be in {q-2, q-1, 0, 1, 2}
            assert!(
                coeff <= 2 || coeff >= Q - 2,
                "CBD eta2 coefficient out of range: {}", coeff
            );
        }
    }

    #[test]
    fn test_cbd_eta3_range() {
        let mut rng = TestRng(67890);
        let poly = cbd_sample(3, &mut rng);
        for &coeff in poly.coeffs.iter() {
            assert!(
                coeff <= 3 || coeff >= Q - 3,
                "CBD eta3 coefficient out of range: {}", coeff
            );
        }
    }

    #[test]
    fn test_uniform_sample_range() {
        let mut rng = TestRng(11111);
        let poly = uniform_sample(&mut rng);
        for &coeff in poly.coeffs.iter() {
            assert!(coeff < Q, "Uniform coefficient out of range: {}", coeff);
        }
    }
}
