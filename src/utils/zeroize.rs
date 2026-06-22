//! Secure memory zeroing for cryptographic material.
//!
//! Ensures keys, S-boxes, round keys, and intermediate states are
//! zeroed from memory when dropped. Uses the `zeroize` crate with
//! derive macros for automatic implementation.

pub use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A vector that zeroizes its contents on drop.
pub type SecretVec = Zeroizing<Vec<u8>>;

/// A boxed slice that zeroizes its contents on drop.
pub type SecretBox = Zeroizing<Box<[u8]>>;

/// Create a new SecretVec with the given capacity, filled with zeros.
#[inline]
pub fn secret_vec(capacity: usize) -> SecretVec {
    Zeroizing::new(vec![0u8; capacity])
}

/// Create a SecretVec from existing data (the source is NOT zeroed).
#[inline]
pub fn secret_vec_from(src: &[u8]) -> SecretVec {
    Zeroizing::new(src.to_vec())
}
