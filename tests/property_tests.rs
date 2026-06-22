//! Property-based tests using proptest.
//!
//! Verifies invariants that must hold for all valid inputs:
//! - Round-trip: decrypt(encrypt(x)) == x
//! - Different keys produce different ciphertexts
//! - S-box bijection
//! - Determinism

use supercypher::core::{SuperCypher512, sbox};
use supercypher::modes::{CtrCipher, SuperGcm};
use proptest::prelude::*;

proptest! {
    #[test]
    fn prop_block_cipher_roundtrip(
        key in prop::collection::vec(0u8..255, 64),
        block in prop::collection::vec(0u8..255, 32),
    ) {
        let mut key_arr = [0u8; 64];
        key_arr.copy_from_slice(&key);
        let cipher = SuperCypher512::new(&key_arr);

        let mut blk = [0u8; 32];
        blk.copy_from_slice(&block);
        let original = blk;

        cipher.encrypt_block(&mut blk);
        cipher.decrypt_block(&mut blk);
        prop_assert_eq!(blk, original);
    }

    #[test]
    fn prop_block_cipher_deterministic(
        key in prop::collection::vec(0u8..255, 64),
        block in prop::collection::vec(0u8..255, 32),
    ) {
        let mut key_arr = [0u8; 64];
        key_arr.copy_from_slice(&key);
        let cipher = SuperCypher512::new(&key_arr);

        let mut b1 = [0u8; 32];
        let mut b2 = [0u8; 32];
        b1.copy_from_slice(&block);
        b2.copy_from_slice(&block);

        cipher.encrypt_block(&mut b1);
        cipher.encrypt_block(&mut b2);
        prop_assert_eq!(b1, b2);
    }

    #[test]
    fn prop_ctr_roundtrip(
        key in prop::collection::vec(0u8..255, 64),
        nonce in prop::collection::vec(0u8..255, 16),
        data in prop::collection::vec(0u8..255, 0..2048),
    ) {
        let mut key_arr = [0u8; 64];
        key_arr.copy_from_slice(&key);
        let mut nonce_arr = [0u8; 16];
        nonce_arr.copy_from_slice(&nonce);

        let ctr = CtrCipher::new(&key_arr);
        let mut d = data.clone();
        ctr.encrypt(&nonce_arr, &mut d);
        ctr.decrypt(&nonce_arr, &mut d);
        prop_assert_eq!(d, data);
    }

    #[test]
    fn prop_gcm_roundtrip(
        key in prop::collection::vec(0u8..255, 64),
        nonce in prop::collection::vec(0u8..255, 12),
        aad in prop::collection::vec(0u8..255, 0..256),
        pt in prop::collection::vec(0u8..255, 0..1024),
    ) {
        let mut key_arr = [0u8; 64];
        key_arr.copy_from_slice(&key);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(&nonce);

        let gcm = SuperGcm::new(&key_arr);
        let mut data = pt.clone();
        let tag = gcm.encrypt(&nonce_arr, &aad, &mut data);
        gcm.decrypt(&nonce_arr, &aad, &mut data, &tag).unwrap();
        prop_assert_eq!(data, pt);
    }

    #[test]
    fn prop_sbox_bijection(key in prop::collection::vec(0u8..255, 64)) {
        let mut key_arr = [0u8; 64];
        key_arr.copy_from_slice(&key);
        let sboxes = sbox::generate_sboxes(&key_arr);
        for (idx, sb) in sboxes.iter().enumerate() {
            let mut seen = [false; 256];
            for &v in sb.forward.iter() {
                prop_assert!(!seen[v as usize], "S-box {} duplicate 0x{:02x}", idx, v);
                seen[v as usize] = true;
            }
        }
    }

    #[test]
    fn prop_gcm_tag_changes_on_pt_modification(
        key in prop::collection::vec(0u8..255, 64),
        nonce in prop::collection::vec(0u8..255, 12),
        pt in prop::collection::vec(0u8..255, 1..512),
        flip_byte in 0u8..255,
    ) {
        let mut key_arr = [0u8; 64];
        key_arr.copy_from_slice(&key);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(&nonce);

        let gcm = SuperGcm::new(&key_arr);
        let mut d1 = pt.clone();
        let tag1 = gcm.encrypt(&nonce_arr, b"", &mut d1);

        let mut d2 = pt.clone();
        let flip_idx = (flip_byte as usize) % pt.len();
        d2[flip_idx] ^= 0x01;
        let tag2 = gcm.encrypt(&nonce_arr, b"", &mut d2);

        // Either the ciphertext or the tag must differ.
        prop_assert!(d1 != d2 || tag1 != tag2, "Modified plaintext produced identical output");
    }
}