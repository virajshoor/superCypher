//! # SuperCypher: Post-Quantum Hybrid Cryptographic System
//!
//! A comprehensive cryptographic library that goes beyond AES-256, featuring:
//!
//! - **SuperCypher-512**: A novel 512-bit block cipher with key-dependent S-boxes,
//!   256-bit blocks, 32 rounds, and an 8x8 MDS matrix with branch number 9
//! - **Four modes of operation**: CTR, CBC (encrypted-IV), GCM-like AEAD, XTS (disk)
//! - **SuperCypher-KEM**: A post-quantum Module-LWE Key Encapsulation Mechanism
//!   (Kyber/ML-KEM-512-inspired, FIPS 203 compatible)
//! - **Hybrid encryption**: Dual-layer security combining classical and post-quantum
//!   cryptography — an attacker must break BOTH layers
//! - **Argon2id KDF**: Memory-hard password-based key derivation
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use supercypher::{kem, hybrid};
//! use rand::rngs::OsRng;
//!
//! // Hybrid encryption (classical + post-quantum)
//! let (pq_pk, pq_sk) = kem::keygen(&mut OsRng);
//!
//! let plaintext = b"Message protected by two independent layers of encryption.";
//! let aad = b"additional data";
//!
//! let ct = hybrid::hybrid_encrypt(&pq_pk, aad, plaintext, &mut OsRng);
//! let pt = hybrid::hybrid_decrypt(&pq_sk, aad, &ct).unwrap();
//! assert_eq!(&pt, plaintext);
//! ```
//!
//! ## Features
//!
//! - `std` (default): Standard library support
//! - `hazmat`: Expose low-level S-box generation and raw round function
//!
//! ## Security Notice
//!
//! SuperCypher is a new cryptographic system and has NOT undergone
//! independent third-party cryptanalysis. Use at your own risk.
//! See the README and security documentation for details.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

pub mod core;
pub mod hybrid;
pub mod kdf;
pub mod kem;
pub mod modes;
pub mod utils;

/// Prelude module: re-exports the most commonly used types and functions.
pub mod prelude {
    pub use crate::core::cipher::{SuperCypher512, BLOCK_SIZE, KEY_SIZE, ROUNDS};
    pub use crate::hybrid::{hybrid_decrypt, hybrid_encrypt, HybridCiphertext, HybridError};
    pub use crate::kdf::Argon2Kdf;
    pub use crate::kem::{
        decapsulate, encapsulate, keygen,
        MlwePublicKey, MlweSecretKey,
        SHARED_SECRET_SIZE,
    };
    pub use crate::modes::{CbcCipher, CtrCipher, SuperGcm, XtsCipher};
}
