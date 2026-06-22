//! CCA-secure Key Encapsulation Mechanism (KEM) using the Fujisaki-Okamoto transform.
//!
//! Transforms the IND-CPA secure PKE into a CCA-secure KEM.
//!
//! ## Operations
//!
//! - `keygen()`: Generate (public_key, secret_key) pair
//! - `encapsulate(pk)`: Generate (ciphertext, shared_secret)
//! - `decapsulate(sk, ct)`: Recover shared_secret from ciphertext
//!
//! ## Fujisaki-Okamoto Transform
//!
//! Encapsulate:
//!   1. m = random 32 bytes
//!   2. r = G(m || H(pk))  -- derandomize
//!   3. ct = PKE.encrypt(pk, m, r)
//!   4. K = H(m || ct)     -- key derivation
//!
//! Decapsulate:
//!   1. m' = PKE.decrypt(sk, ct)
//!   2. r' = G(m' || H(pk))
//!   3. ct' = PKE.encrypt(pk, m', r')
//!   4. If ct' == ct: K = H(m' || ct)
//!      Else: K = H(z || ct)  -- implicit rejection
//!
//! ## Constant-Time Properties
//!
//! - Re-encryption and comparison are constant-time
//! - Implicit rejection prevents oracle attacks
//! - All hash operations use domain-separated Blake3

use crate::kem::indcpa::{self, Ciphertext, PublicKey, SecretKey};
use crate::kem::params::*;
use rand_core::RngCore;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// ML-KEM public key (CCA-secure).
#[derive(Clone, Debug, Zeroize)]
pub struct MlwePublicKey {
    /// IND-CPA public key.
    pub pk: PublicKey,
    /// Hash of public key for FO transform.
    pub hpk: [u8; 32],
}

/// ML-KEM secret key (CCA-secure).
#[derive(Clone, Debug, Zeroize)]
pub struct MlweSecretKey {
    /// IND-CPA secret key.
    pub sk: SecretKey,
    /// Public key (needed for FO transform re-encryption).
    pub pk: PublicKey,
    /// Hash of public key.
    pub hpk: [u8; 32],
    /// Implicit rejection seed z.
    pub z: [u8; 32],
}

/// Generate a CCA-secure ML-KEM keypair.
pub fn keygen(rng: &mut impl RngCore) -> (MlwePublicKey, MlweSecretKey) {
    // Generate IND-CPA keypair
    let (pk, sk) = indcpa::keygen(rng);

    // Compute H(pk) for FO transform
    let hpk = hash_pk(&pk);

    // Generate implicit rejection seed z
    let mut z = [0u8; 32];
    rng.fill_bytes(&mut z);

    let mlwe_pk = MlwePublicKey {
        pk: pk.clone(),
        hpk,
    };

    let mlwe_sk = MlweSecretKey {
        sk,
        pk,
        hpk,
        z,
    };

    (mlwe_pk, mlwe_sk)
}

/// Encapsulate: generate a shared secret and ciphertext for the given public key.
pub fn encapsulate(
    pk: &MlwePublicKey,
    rng: &mut impl RngCore,
) -> (Ciphertext, [u8; SHARED_SECRET_SIZE]) {
    // Step 1: Generate random message m
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m);

    // Step 2: Derandomize: r = G(m || H(pk))
    let r = g_function(&m, &pk.hpk);

    // Step 3: Encrypt m using derandomized r
    // We need to create a deterministic RNG from r
    let ct = encrypt_deterministic(&pk.pk, &m, &r);

    // Step 4: Derive shared secret K = H(m || ct)
    let k = kdf_function(&m, &ct);

    (ct, k)
}

/// Decapsulate: recover the shared secret from a ciphertext.
///
/// Uses implicit rejection: if re-encryption fails, returns H(z || ct)
/// instead of an error. This prevents decapsulation oracle attacks.
/// All operations are constant-time.
pub fn decapsulate(
    sk: &MlweSecretKey,
    ct: &Ciphertext,
) -> [u8; SHARED_SECRET_SIZE] {
    // Step 1: Decrypt to get m'
    let m_prime = indcpa::decrypt(&sk.sk, ct);

    // Step 2: Derandomize: r' = G(m' || H(pk))
    let r_prime = g_function(&m_prime, &sk.hpk);

    // Step 3: Re-encrypt to get ct'
    let ct_prime = encrypt_deterministic(&sk.pk, &m_prime, &r_prime);

    // Step 4: Compare ct' with ct in constant time
    let ct_match = ciphertext_eq(&ct_prime, ct);

    // Step 5: Derive both possible shared secrets
    let k_real = kdf_function(&m_prime, ct);
    let k_implicit = kdf_function(&sk.z, ct);

    // Step 6: Constant-time selection based on ct_match
    let mut result = [0u8; SHARED_SECRET_SIZE];
    for i in 0..SHARED_SECRET_SIZE {
        result[i] = u8::conditional_select(
            &k_implicit[i],
            &k_real[i],
            ct_match,
        );
    }

    result
}

/// Hash the public key for the FO transform.
fn hash_pk(pk: &PublicKey) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SuperCypher-KEM v1 hash public key");
    hasher.update(&pk.seed_a);
    for poly in pk.t.polys.iter() {
        hasher.update(&poly.to_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// G function: derive randomness for encryption from message and H(pk).
///
/// G(m || hpk) -> 64 bytes of randomness for derandomized encryption.
fn g_function(m: &[u8; 32], hpk: &[u8; 32]) -> [u8; 64] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SuperCypher-KEM v1 G function");
    hasher.update(m);
    hasher.update(hpk);
    let mut output = [0u8; 64];
    hasher.finalize_xof().fill(&mut output);
    output
}

/// KDF function: derive shared secret from message and ciphertext.
///
/// K = H(m || ct)
fn kdf_function(m: &[u8; 32], ct: &Ciphertext) -> [u8; SHARED_SECRET_SIZE] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"SuperCypher-KEM v1 KDF");
    hasher.update(m);
    // Hash the ciphertext
    for poly in ct.u.polys.iter() {
        hasher.update(&poly.to_bytes());
    }
    hasher.update(&ct.v.to_bytes());
    *hasher.finalize().as_bytes()
}

/// Deterministic encryption using seed bytes as randomness.
fn encrypt_deterministic(
    pk: &PublicKey,
    m: &[u8; 32],
    seed: &[u8; 64],
) -> Ciphertext {
    // Create a deterministic RNG from the seed
    let mut deterministic_rng = Blake3Rng::new(seed);
    indcpa::encrypt(pk, m, &mut deterministic_rng)
}

/// Constant-time ciphertext equality check.
fn ciphertext_eq(a: &Ciphertext, b: &Ciphertext) -> subtle::Choice {
    let mut result = subtle::Choice::from(1u8);
    for i in 0..K {
        for j in 0..N {
            result &= a.u.polys[i].coeffs[j].ct_eq(&b.u.polys[i].coeffs[j]);
        }
    }
    for j in 0..N {
        result &= a.v.coeffs[j].ct_eq(&b.v.coeffs[j]);
    }
    result
}

/// A simple deterministic RNG backed by Blake3 XOF.
struct Blake3Rng {
    xof: blake3::OutputReader,
}

impl Blake3Rng {
    fn new(seed: &[u8; 64]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"SuperCypher-KEM v1 deterministic RNG");
        hasher.update(seed);
        Blake3Rng {
            xof: hasher.finalize_xof(),
        }
    }
}

impl RngCore for Blake3Rng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.xof.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.xof.fill(dest);
        Ok(())
    }
}

// CryptoRng is not implemented because this is deterministic (not truly random)

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn test_kem_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xBEEF);

        let (pk, sk) = keygen(&mut rng);
        let (ct, ss_encap) = encapsulate(&pk, &mut rng);
        let ss_decap = decapsulate(&sk, &ct);

        assert_eq!(ss_encap, ss_decap, "KEM shared secret mismatch");
    }

    #[test]
    fn test_kem_different_ciphertexts() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xCAFE);

        let (pk, _sk) = keygen(&mut rng);

        let (_ct1, ss1) = encapsulate(&pk, &mut rng);
        let (_ct2, ss2) = encapsulate(&pk, &mut rng);

        // Different encapsulations should produce different ciphertexts and secrets
        assert_ne!(ss1, ss2, "Different encapsulations should have different shared secrets");
    }

    #[test]
    fn test_kem_implicit_rejection() {
        let mut rng = ChaCha20Rng::seed_from_u64(0xFEED);

        let (pk, sk) = keygen(&mut rng);
        let (mut ct, _ss) = encapsulate(&pk, &mut rng);

        // Corrupt the ciphertext
        ct.u.polys[0].coeffs[0] ^= 1;

        // Decapsulation should still succeed (implicit rejection, no error)
        let ss_decap = decapsulate(&sk, &ct);

        // The result should be deterministic (based on z and corrupted ct)
        let ss_decap2 = decapsulate(&sk, &ct);
        assert_eq!(ss_decap, ss_decap2,
            "Implicit rejection should be deterministic");
    }

    #[test]
    fn test_kem_multiple_roundtrips() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x12345);

        let (pk, sk) = keygen(&mut rng);

        for _ in 0..100 {
            let (ct, ss_encap) = encapsulate(&pk, &mut rng);
            let ss_decap = decapsulate(&sk, &ct);
            assert_eq!(ss_encap, ss_decap);
        }
    }
}
