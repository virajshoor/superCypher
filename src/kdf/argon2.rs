//! Argon2id key derivation for password-based key generation.
//!
//! Wraps the RustCrypto `argon2` crate with SuperCypher-specific
//! recommended parameters and ergonomic API for deriving 512-bit keys.
//!
//! ## Recommended Parameters (2026)
//!
//! - Memory: 64 MiB (minimum)
//! - Iterations: 3 (minimum)
//! - Parallelism: 4 (interactive) or 1 (server-side)
//!
//! These parameters should be increased over time as hardware improves.
//! The defaults are conservative for 2026 and provide strong protection
//! against GPU/ASIC/FPGA password cracking attacks.

use crate::core::cipher::KEY_SIZE;
use argon2::{Argon2, Algorithm, Params, Version};

/// Argon2id KDF wrapper for SuperCypher.
pub struct Argon2Kdf {
    inner: Argon2<'static>,
}

impl Argon2Kdf {
    /// Create a new Argon2id KDF with recommended parameters.
    ///
    /// Uses 64 MiB memory, 3 iterations, 4 lanes (parallelism).
    /// These are the recommended minimums for 2026.
    pub fn recommended() -> Self {
        Self::new(65536, 3, 4) // 64 MiB in KiB
    }

    /// Create a new Argon2id KDF with custom parameters.
    ///
    /// - `m_cost_kib`: Memory cost in KiB (e.g., 65536 for 64 MiB)
    /// - `t_cost`: Number of iterations (e.g., 3)
    /// - `p_cost`: Degree of parallelism (e.g., 4)
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Self {
        let params = Params::new(m_cost_kib, t_cost, p_cost, None)
            .expect("Argon2id parameters should be valid");

        let inner = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        Argon2Kdf { inner }
    }

    /// Derive a 512-bit (64-byte) key from a password and salt.
    ///
    /// This is the primary method for generating SuperCypher-512 master keys
    /// from human-memorable passwords.
    pub fn derive_512bit_key(&self, password: &[u8], salt: &[u8]) -> [u8; KEY_SIZE] {
        let mut key = [0u8; KEY_SIZE];
        self.derive_key(password, salt, &mut key)
            .expect("64-byte output should always fit in Argon2");
        key
    }

    /// Derive arbitrary-length key material from a password and salt.
    ///
    /// Returns an error if the output length exceeds Argon2's maximum.
    /// Salts shorter than 8 bytes are transparently expanded via Blake3 to
    /// satisfy Argon2's minimum salt length requirement.
    pub fn derive_key(
        &self,
        password: &[u8],
        salt: &[u8],
        output: &mut [u8],
    ) -> Result<(), argon2::Error> {
        if salt.len() >= 8 {
            self.inner.hash_password_into(password, salt, output)
        } else {
            // Expand short salts to 16 bytes via Blake3
            let mut h = blake3::Hasher::new();
            h.update(b"SuperCypher salt expansion");
            h.update(salt);
            let expanded = *h.finalize().as_bytes();
            self.inner.hash_password_into(password, &expanded, output)
        }
    }
}

impl Default for Argon2Kdf {
    fn default() -> Self {
        Self::recommended()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2_derive_key() {
        let kdf = Argon2Kdf::new(4096, 1, 1); // Minimal params for fast test
        let password = b"correct horse battery staple";
        let salt = b"random salt value";

        let key1 = kdf.derive_512bit_key(password, salt);
        let key2 = kdf.derive_512bit_key(password, salt);

        // Deterministic: same password + salt = same key
        assert_eq!(key1, key2);
    }

    #[test]
    fn test_argon2_different_passwords() {
        let kdf = Argon2Kdf::new(4096, 1, 1);
        let salt = b"random salt value";

        let key1 = kdf.derive_512bit_key(b"password1", salt);
        let key2 = kdf.derive_512bit_key(b"password2", salt);

        assert_ne!(key1, key2);
    }

    #[test]
    fn test_argon2_different_salts() {
        let kdf = Argon2Kdf::new(4096, 1, 1);
        let password = b"correct horse battery staple";

        let key1 = kdf.derive_512bit_key(password, b"salt1");
        let key2 = kdf.derive_512bit_key(password, b"salt2");

        assert_ne!(key1, key2);
    }

    #[test]
    fn test_argon2_output_size() {
        let kdf = Argon2Kdf::new(4096, 1, 1);
        let key = kdf.derive_512bit_key(b"test", b"salt");
        assert_eq!(key.len(), KEY_SIZE);
    }
}
