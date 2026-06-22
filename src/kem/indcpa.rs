//! IND-CPA secure Public-Key Encryption (PKE) for ML-KEM.
//!
//! This is the inner encryption scheme that is transformed into a
//! CCA-secure KEM via the Fujisaki-Okamoto transform.
//!
//! ## Operations
//!
//! - `keygen()`: Generate public key (t, A) and secret key (s)
//! - `encrypt(pk, message, r)`: Encrypt message with randomness r
//! - `decrypt(sk, ciphertext)`: Decrypt ciphertext to recover message
//!
//! ## Mathematical Structure
//!
//! Public key: t = A * s + e (mod q)
//! Encryption: u = A^T * r + e1, v = t^T * r + e2 + encode(message)
//! Decryption: v - s^T * u = encode(message) + small_noise -> decode -> message

use crate::kem::params::*;
use crate::kem::poly::Poly;
use crate::kem::sampling;
use rand_core::RngCore;
use zeroize::Zeroize;

/// A vector of k polynomials (for module-LWE operations).
#[derive(Clone, Debug, Zeroize)]
pub struct PolyVec {
    pub polys: [Poly; K],
}

impl PolyVec {
    pub fn zero() -> Self {
        PolyVec {
            polys: [Poly::zero(), Poly::zero()],
        }
    }

    pub fn add(&self, rhs: &PolyVec) -> PolyVec {
        let mut result = PolyVec::zero();
        for i in 0..K {
            result.polys[i] = self.polys[i].add(&rhs.polys[i]);
        }
        result
    }

    pub fn sub(&self, rhs: &PolyVec) -> PolyVec {
        let mut result = PolyVec::zero();
        for i in 0..K {
            result.polys[i] = self.polys[i].sub(&rhs.polys[i]);
        }
        result
    }

    /// Add another PolyVec into this one (in place).
    pub fn add_assign(&mut self, rhs: &PolyVec) {
        for i in 0..K {
            self.polys[i].add_assign(&rhs.polys[i]);
        }
    }

    /// Compute the dot product with another PolyVec: sum(poly_i * rhs_i).
    pub fn dot(&self, rhs: &PolyVec) -> Poly {
        let mut result = self.polys[0].mul(&rhs.polys[0]);
        for i in 1..K {
            result.add_assign(&self.polys[i].mul(&rhs.polys[i]));
        }
        result
    }

    /// NTT-transform all polynomials in the vector.
    pub fn ntt(&mut self) {
        for poly in self.polys.iter_mut() {
            poly.ntt();
        }
    }

    /// Inverse NTT-transform all polynomials.
    pub fn intt(&mut self) {
        for poly in self.polys.iter_mut() {
            poly.intt();
        }
    }

    /// Serialize to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(K * N * 2);
        for poly in self.polys.iter() {
            bytes.extend_from_slice(&poly.to_bytes());
        }
        bytes
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut pv = PolyVec::zero();
        for i in 0..K {
            let start = i * N * 2;
            let poly_bytes: &[u8; N * 2] = bytes[start..start + N * 2].try_into().unwrap();
            pv.polys[i] = Poly::from_bytes(poly_bytes);
        }
        pv
    }
}

/// A k x k matrix of polynomials (the public matrix A).
#[derive(Clone, Debug)]
pub struct PolyMat {
    pub rows: [PolyVec; K],
}

impl PolyMat {
    /// Generate the public matrix A from a 32-byte seed (deterministic).
    ///
    /// Uses the seed to generate uniformly random polynomials via XOF.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // Use Blake3 XOF to expand the seed into k*k*N coefficients
        let mut xof = blake3::Hasher::new();
        xof.update(seed);
        xof.update(b"SuperCypher-KEM v1 matrix A");
        let mut output_reader = xof.finalize_xof();

        let mut mat = PolyMat {
            rows: [PolyVec::zero(), PolyVec::zero()],
        };

        for i in 0..K {
            for j in 0..K {
                let mut poly = Poly::zero();
                for coeff in poly.coeffs.iter_mut() {
                    // Rejection sampling for uniform mod q
                    loop {
                        let mut bytes = [0u8; 3];
                        output_reader.fill(&mut bytes);
                        let val = u16::from_le_bytes([bytes[0], bytes[1]]);
                        if val < 63251 {
                            *coeff = val % Q;
                            break;
                        }
                    }
                }
                mat.rows[i].polys[j] = poly;
            }
        }

        mat
    }

    /// Multiply matrix by vector: result[i] = sum_j A[i][j] * v[j].
    pub fn mul_vec(&self, v: &PolyVec) -> PolyVec {
        let mut result = PolyVec::zero();
        for i in 0..K {
            result.polys[i] = self.rows[i].dot(v);
        }
        result
    }

    /// Transpose-multiply: result[i] = sum_j A[j][i] * v[j].
    pub fn transpose_mul_vec(&self, v: &PolyVec) -> PolyVec {
        let mut result = PolyVec::zero();
        for i in 0..K {
            let mut sum = Poly::zero();
            for j in 0..K {
                sum.add_assign(&self.rows[j].polys[i].mul(&v.polys[j]));
            }
            result.polys[i] = sum;
        }
        result
    }
}

/// IND-CPA public key.
#[derive(Clone, Debug, Zeroize)]
pub struct PublicKey {
    pub t: PolyVec,  // t = A*s + e
    pub seed_a: [u8; 32], // Seed for generating A
}

/// IND-CPA secret key.
#[derive(Clone, Debug, Zeroize)]
pub struct SecretKey {
    pub s: PolyVec,  // Secret vector
}

/// IND-CPA ciphertext.
#[derive(Clone, Debug)]
pub struct Ciphertext {
    pub u: PolyVec,  // u = A^T * r + e1
    pub v: Poly,     // v = t^T * r + e2 + encode(m)
}

/// Generate an IND-CPA keypair.
pub fn keygen(rng: &mut impl RngCore) -> (PublicKey, SecretKey) {
    // Generate random 32-byte seed for matrix A
    let mut seed_a = [0u8; 32];
    rng.fill_bytes(&mut seed_a);

    // Generate matrix A from seed
    let a = PolyMat::from_seed(&seed_a);

    // Sample secret vector s from CBD_eta1
    let mut s = PolyVec::zero();
    for i in 0..K {
        s.polys[i] = sampling::cbd_sample(ETA1, rng);
    }

    // Sample error vector e from CBD_eta1
    let mut e = PolyVec::zero();
    for i in 0..K {
        e.polys[i] = sampling::cbd_sample(ETA1, rng);
    }

    // Compute t = A*s + e using schoolbook negacyclic multiplication
    // (cyclic NTT is unavailable with these parameters; see ntt module docs)
    let mut t = PolyVec::zero();
    for i in 0..K {
        let mut sum = Poly::zero();
        for j in 0..K {
            sum.add_assign(&a.rows[i].polys[j].mul(&s.polys[j]));
        }
        t.polys[i] = sum;
    }
    t.add_assign(&e);

    // Reduce mod q (schoolbook mul already reduces, but be safe)
    for i in 0..K {
        for j in 0..N {
            t.polys[i].coeffs[j] %= Q;
        }
    }

    (PublicKey { t, seed_a }, SecretKey { s })
}

/// IND-CPA encrypt a 32-byte message.
pub fn encrypt(pk: &PublicKey, message: &[u8; 32], rng: &mut impl RngCore) -> Ciphertext {
    // Generate matrix A from seed
    let a = PolyMat::from_seed(&pk.seed_a);

    // Sample random vector r from CBD_eta1
    let mut r = PolyVec::zero();
    for i in 0..K {
        r.polys[i] = sampling::cbd_sample(ETA1, rng);
    }

    // Sample error e1 from CBD_eta2
    let mut e1 = PolyVec::zero();
    for i in 0..K {
        e1.polys[i] = sampling::cbd_sample(ETA2, rng);
    }

    // Sample error e2 from CBD_eta2
    let e2 = sampling::cbd_sample(ETA2, rng);

    // Compute u = A^T * r + e1 using schoolbook negacyclic multiplication.
    // u[i] = sum_j A[j][i] * r[j] + e1[i]
    let mut u = PolyVec::zero();
    for i in 0..K {
        let mut sum = Poly::zero();
        for j in 0..K {
            sum.add_assign(&a.rows[j].polys[i].mul(&r.polys[j]));
        }
        u.polys[i] = sum;
    }
    u.add_assign(&e1);

    // Compute v = t^T * r + e2 + encode(message) using schoolbook negacyclic mul.
    // v = sum_i t[i] * r[i] + e2 + encode(m)
    let mut v = Poly::zero();
    for i in 0..K {
        v.add_assign(&pk.t.polys[i].mul(&r.polys[i]));
    }
    v.add_assign(&e2);
    v.add_assign(&encode_message(message));

    // Compress u and v
    let u_compressed = PolyVec {
        polys: [u.polys[0].compress(DU), u.polys[1].compress(DU)],
    };
    let v_compressed = v.compress(DV);

    Ciphertext {
        u: u_compressed,
        v: v_compressed,
    }
}

/// IND-CPA decrypt a ciphertext.
pub fn decrypt(sk: &SecretKey, ct: &Ciphertext) -> [u8; 32] {
    // Decompress u and v
    let mut u = PolyVec::zero();
    for i in 0..K {
        u.polys[i] = ct.u.polys[i].decompress(DU);
    }
    let v = ct.v.decompress(DV);

    // Compute v - s^T * u using schoolbook negacyclic multiplication.
    // s^T * u = sum_i s[i] * u[i]
    let mut su = Poly::zero();
    for i in 0..K {
        su.add_assign(&sk.s.polys[i].mul(&u.polys[i]));
    }

    let msg_noisy = v.sub(&su);

    // Decode message
    decode_message(&msg_noisy)
}

/// Encode a 32-byte message into a polynomial.
///
/// Each bit of the message is encoded as a coefficient:
/// bit 0 -> 0, bit 1 -> ceil(q/2) = 1665
fn encode_message(msg: &[u8; 32]) -> Poly {
    let mut poly = Poly::zero();
    for byte_idx in 0..32 {
        for bit_idx in 0..8 {
            let bit = (msg[byte_idx] >> bit_idx) & 1;
            let coeff_idx = byte_idx * 8 + bit_idx;
            poly.coeffs[coeff_idx] = if bit == 1 { (Q + 1) / 2 } else { 0 };
        }
    }
    poly
}

/// Decode a noisy polynomial back into a 32-byte message.
///
/// Each coefficient is decoded: close to 0 -> bit 0, close to ceil(q/2) -> bit 1.
fn decode_message(poly: &Poly) -> [u8; 32] {
    let half_q = (Q + 1) / 2; // 1665
    let _quarter_q = Q / 4;    // 832

    let mut msg = [0u8; 32];
    for byte_idx in 0..32 {
        let mut byte = 0u8;
        for bit_idx in 0..8 {
            let coeff_idx = byte_idx * 8 + bit_idx;
            let coeff = poly.coeffs[coeff_idx];

            // If coeff is closer to half_q than to 0, bit = 1
            // Distance to 0: min(coeff, q-coeff)
            // Distance to half_q: min(|coeff - half_q|, q - |coeff - half_q|)
            let dist_0 = std::cmp::min(coeff, Q - coeff);
            let diff_half = if coeff >= half_q { coeff - half_q } else { half_q - coeff };
            let dist_half = std::cmp::min(diff_half, Q - diff_half);

            if dist_half < dist_0 {
                byte |= 1 << bit_idx;
            }
        }
        msg[byte_idx] = byte;
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_indcpa_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xDEADBEEF);

        let (pk, sk) = keygen(&mut rng);

        let message = [0x42u8; 32];
        let ct = encrypt(&pk, &message, &mut rng);
        let decrypted = decrypt(&sk, &ct);

        assert_eq!(decrypted, message, "IND-CPA roundtrip failed");
    }

    #[test]
    fn test_indcpa_different_messages() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE);

        let (pk, sk) = keygen(&mut rng);

        let msg1 = [0x00u8; 32];
        let msg2 = [0xFFu8; 32];

        let ct1 = encrypt(&pk, &msg1, &mut rng);
        let ct2 = encrypt(&pk, &msg2, &mut rng);

        let dec1 = decrypt(&sk, &ct1);
        let dec2 = decrypt(&sk, &ct2);

        assert_eq!(dec1, msg1);
        assert_eq!(dec2, msg2);
    }

    #[test]
    fn test_encode_decode() {
        let msg = [0xA5u8; 32]; // 10100101 pattern
        let encoded = encode_message(&msg);
        let decoded = decode_message(&encoded);
        assert_eq!(decoded, msg);
    }
}
