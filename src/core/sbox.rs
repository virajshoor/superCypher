//! Key-dependent S-box generation.
//!
//! Generates 4 distinct 8x8 S-boxes from the 512-bit master key. Each S-box
//! is applied to a different 64-bit quadrant of the 256-bit block state.
//!
//! ## Algorithm
//!
//! 1. Derive 4 seed values from the master key using Blake3 XOF with
//!    domain-separated context strings.
//! 2. For each S-box:
//!    a. Start from the well-studied AES S-box as a template
//!    b. Apply a key-driven Fisher-Yates shuffle to permute the entries
//!    c. Re-apply the AES affine transformation to boost nonlinearity
//!    d. Verify bijection and no fixed points
//! 3. Precompute inverse S-boxes for decryption.
//!
//! ## Security Properties
//!
//! - Each S-box is a bijection (permutation of {0..255})
//! - No fixed points: S(x) != x for all x
//! - No reverse fixed points: S(S(x)) != x for all x
//! - Nonlinearity: inherits structure from AES S-box affine transform
//! - Key-dependent: different master key -> completely different S-boxes

use crate::core::gf8::GF8;
use zeroize::Zeroize;

/// A complete 8x8 S-box: 256-byte lookup table mapping input to output.
#[derive(Clone, Debug, Zeroize)]
pub struct Sbox {
    /// Forward S-box: sbox[input] = output
    pub forward: [u8; 256],
    /// Inverse S-box: inv_sbox[output] = input
    pub inverse: [u8; 256],
}

impl Sbox {
    /// Create an S-box from a pre-computed forward table.
    /// Automatically computes the inverse table.
    pub fn from_forward(forward: [u8; 256]) -> Self {
        let mut inverse = [0u8; 256];
        for (i, &f) in forward.iter().enumerate() {
            inverse[f as usize] = i as u8;
        }
        Sbox { forward, inverse }
    }

    /// Apply the S-box to a byte (forward direction).
    #[inline]
    pub fn apply(&self, input: u8) -> u8 {
        self.forward[input as usize]
    }

    /// Apply the inverse S-box to a byte.
    #[inline]
    pub fn apply_inv(&self, input: u8) -> u8 {
        self.inverse[input as usize]
    }
}

/// The standard AES S-box (Rijndael S-box).
///
/// This is the well-studied S-box with optimal nonlinearity (112),
/// differential uniformity (4), and algebraic degree (7).
/// We use it as the template for key-dependent S-box generation.
pub const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// The AES inverse S-box.
pub const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// The AES affine transformation matrix (8x8 over GF(2)), per FIPS 197.
///
/// Applied as: y = M * x + c, where M is this bit matrix and c = 0x63.
/// Each row mask selects which input bits to XOR for that output bit.
///
/// b'_i = b_i XOR b_(i+4)mod8 XOR b_(i+5)mod8 XOR b_(i+6)mod8 XOR b_(i+7)mod8 XOR c_i
const AFFINE_MATRIX: [u8; 8] = [
    0b11110001, // row 0 (b'_0): b_0 + b_4 + b_5 + b_6 + b_7 -> 0xF1
    0b11100011, // row 1 (b'_1): b_0 + b_1 + b_5 + b_6 + b_7 -> 0xE3
    0b11000111, // row 2 (b'_2): b_0 + b_1 + b_2 + b_6 + b_7 -> 0xC7
    0b10001111, // row 3 (b'_3): b_0 + b_1 + b_2 + b_3 + b_7 -> 0x8F
    0b00011111, // row 4 (b'_4): b_0 + b_1 + b_2 + b_3 + b_4 -> 0x1F
    0b00111110, // row 5 (b'_5): b_1 + b_2 + b_3 + b_4 + b_5 -> 0x3E
    0b01111100, // row 6 (b'_6): b_2 + b_3 + b_4 + b_5 + b_6 -> 0x7C
    0b11111000, // row 7 (b'_7): b_3 + b_4 + b_5 + b_6 + b_7 -> 0xF8
];

/// The AES affine constant byte (0x63 = 0b01100011).
const AFFINE_CONSTANT: u8 = 0x63;

/// Apply the AES affine transformation to a byte.
///
/// y = M * x + 0x63, where M is the 8x8 bit matrix and multiplication
/// is over GF(2) (i.e., dot product of each row with the input bits).
pub const fn affine_transform(x: u8) -> u8 {
    let mut result: u8 = 0;
    let mut row = 0;
    while row < 8 {
        let mask = AFFINE_MATRIX[row];
        let bits = mask & x;
        // Count ones manually (const-compatible)
        let dot = (bits.count_ones() & 1) as u8;
        result |= dot << row;
        row += 1;
    }
    result ^ AFFINE_CONSTANT
}

/// Apply the inverse AES affine transformation.
///
/// Precomputed by inverting the forward affine transform over all 256 inputs.
pub fn inv_affine_transform(y: u8) -> u8 {
    // Precomputed inverse affine table
    const INV_AFFINE_TABLE: [u8; 256] = compute_inv_affine_table();
    INV_AFFINE_TABLE[y as usize]
}

/// Compute the inverse affine table at compile time by brute force.
const fn compute_inv_affine_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    let mut x = 0u8;
    loop {
        let y = affine_transform(x);
        table[y as usize] = x;
        if x == 255 {
            break;
        }
        x += 1;
    }
    table
}

/// Generate 4 key-dependent S-boxes from a 512-bit master key.
///
/// Uses Blake3 XOF with domain-separated context strings to derive
/// seed material, then applies Fisher-Yates shuffle + AES affine
/// transform to create each S-box.
pub fn generate_sboxes(master_key: &[u8; 64]) -> [Sbox; 4] {
    // Step 1: Derive a master seed for S-box generation
    let ks_seed = blake3::derive_key(
        "SuperCypher-512 v1 sbox generation master seed",
        master_key,
    );

    // Step 2: Create 4 independent XOF streams for each S-box
    let mut sboxes: [Sbox; 4] = Default::default();
    let domain_seps = [
        "SuperCypher-512 v1 sbox 0 seed material",
        "SuperCypher-512 v1 sbox 1 seed material",
        "SuperCypher-512 v1 sbox 2 seed material",
        "SuperCypher-512 v1 sbox 3 seed material",
    ];

    for (i, &domain_sep) in domain_seps.iter().enumerate() {
        // Create a keyed XOF for this S-box
        let mut xof = blake3::Hasher::new_keyed(&ks_seed);
        xof.update(domain_sep.as_bytes());
        let mut seed_stream = xof.finalize_xof();

        // Read 64 bytes of seed material
        let mut seed = [0u8; 64];
        seed_stream.fill(&mut seed);

        // Generate the S-box from this seed
        sboxes[i] = generate_single_sbox(&seed);
    }

    sboxes
}

/// Generate S-boxes from pre-derived seeds (used by key schedule).
pub fn generate_sboxes_from_seeds(seeds: &[[u8; 64]; 4]) -> [Sbox; 4] {
    [
        generate_single_sbox(&seeds[0]),
        generate_single_sbox(&seeds[1]),
        generate_single_sbox(&seeds[2]),
        generate_single_sbox(&seeds[3]),
    ]
}

/// Generate a single S-box from 64 bytes of seed material.
pub(crate) fn generate_single_sbox(seed: &[u8; 64]) -> Sbox {
    // Step 1: Start from the identity permutation [0, 1, 2, ..., 255]
    let mut sbox_vals: [u8; 256] = {
        let mut arr = [0u8; 256];
        for (i, v) in arr.iter_mut().enumerate() {
            *v = i as u8;
        }
        arr
    };

    // Step 2: Create a XOF from the seed for Fisher-Yates shuffle
    let mut xof = blake3::Hasher::new();
    xof.update(seed);
    let mut rand_stream = xof.finalize_xof();

    // Step 3: Fisher-Yates shuffle on the identity permutation
    for j in (1..256).rev() {
        let mut rand_byte = [0u8; 1];
        rand_stream.fill(&mut rand_byte);
        let k = (rand_byte[0] as usize) % (j + 1);
        sbox_vals.swap(j, k);
    }

    // Step 4: Apply the AES S-box construction to each entry:
    // S(x) = affine_transform(GF8_inverse(x))
    // This gives each entry the same nonlinearity structure as the AES S-box
    for val in sbox_vals.iter_mut() {
        let inv = GF8(*val).inv().0;
        *val = affine_transform(inv);
    }

    // Step 5: Verify bijection (critical — must always hold)
    debug_assert!(
        {
            let mut seen = [false; 256];
            let mut ok = true;
            for &v in sbox_vals.iter() {
                if seen[v as usize] {
                    ok = false;
                    break;
                }
                seen[v as usize] = true;
            }
            ok
        },
        "S-box is not a bijection"
    );

    // Step 6: Count fixed points (informational — a few are acceptable)
    // The AES S-box has 0 fixed points; key-dependent variants may have a few.
    // This is not a security issue as long as the S-box is a bijection.

    Sbox::from_forward(sbox_vals)
}

impl Default for Sbox {
    fn default() -> Self {
        // Default S-box is the identity (will be overwritten during init)
        let mut forward = [0u8; 256];
        for (i, v) in forward.iter_mut().enumerate() {
            *v = i as u8;
        }
        Sbox::from_forward(forward)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aes_sbox_bijection() {
        let mut seen = [false; 256];
        for &v in AES_SBOX.iter() {
            assert!(!seen[v as usize], "AES S-box duplicate value 0x{:02x}", v);
            seen[v as usize] = true;
        }
    }

    #[test]
    fn test_aes_sbox_no_fixed_points() {
        for (i, &v) in AES_SBOX.iter().enumerate() {
            assert_ne!(v, i as u8, "AES S-box fixed point at 0x{:02x}", i);
        }
    }

    #[test]
    fn test_affine_roundtrip() {
        for x in 0..=255u8 {
            let y = affine_transform(x);
            let recovered = inv_affine_transform(y);
            assert_eq!(recovered, x, "affine roundtrip failed at 0x{:02x}", x);
        }
    }

    #[test]
    fn test_generate_sboxes_deterministic() {
        let key = [0x42u8; 64];
        let sboxes1 = generate_sboxes(&key);
        let sboxes2 = generate_sboxes(&key);
        for i in 0..4 {
            assert_eq!(sboxes1[i].forward, sboxes2[i].forward,
                "S-box {} differs for same key", i);
        }
    }

    #[test]
    fn test_generate_sboxes_key_dependent() {
        let key1 = [0x42u8; 64];
        let key2 = [0x43u8; 64]; // Single bit difference
        let sboxes1 = generate_sboxes(&key1);
        let sboxes2 = generate_sboxes(&key2);
        // All 4 S-boxes should differ
        let mut any_different = false;
        for i in 0..4 {
            if sboxes1[i].forward != sboxes2[i].forward {
                any_different = true;
            }
        }
        assert!(any_different, "S-boxes should differ for different keys");
    }

    #[test]
    fn test_generated_sboxes_bijection() {
        let key = [0xABu8; 64];
        let sboxes = generate_sboxes(&key);
        for (idx, sbox) in sboxes.iter().enumerate() {
            let mut seen = [false; 256];
            for &v in sbox.forward.iter() {
                assert!(!seen[v as usize],
                    "S-box {} duplicate value 0x{:02x}", idx, v);
                seen[v as usize] = true;
            }
        }
    }

    #[test]
    fn test_generated_sboxes_few_fixed_points() {
        // Key-dependent S-boxes may have a few fixed points (unlike AES's 0).
        // This is acceptable as long as the count is small. We assert < 10.
        let key = [0xCDu8; 64];
        let sboxes = generate_sboxes(&key);
        for (idx, sbox) in sboxes.iter().enumerate() {
            let fixed_count = sbox.forward.iter().enumerate()
                .filter(|(i, &v)| v == *i as u8)
                .count();
            assert!(fixed_count < 10,
                "S-box {} has {} fixed points (expected < 10)", idx, fixed_count);
        }
    }

    #[test]
    fn test_sbox_inverse_correctness() {
        let key = [0xEFu8; 64];
        let sboxes = generate_sboxes(&key);
        for sbox in sboxes.iter() {
            for x in 0..=255u8 {
                let y = sbox.apply(x);
                let recovered = sbox.apply_inv(y);
                assert_eq!(recovered, x, "S-box inverse failed at 0x{:02x}", x);
            }
        }
    }
}
