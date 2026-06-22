//! Integration tests: round-trip and cross-mode consistency.

use supercypher::core::SuperCypher512;
use supercypher::kem;
use supercypher::hybrid;
use supercypher::modes::{CbcCipher, CtrCipher, SuperGcm, XtsCipher};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

#[test]
fn integration_block_cipher_roundtrip() {
    let mut rng = ChaCha20Rng::seed_from_u64(0xABCDEF);
    use rand::RngCore;
    for _ in 0..50 {
        let mut key = [0u8; 64];
        rng.fill_bytes(&mut key);
        let cipher = SuperCypher512::new(&key);

        let mut block = [0u8; 32];
        rng.fill_bytes(&mut block);
        let original = block;

        cipher.encrypt_block(&mut block);
        cipher.decrypt_block(&mut block);
        assert_eq!(block, original);
    }
}

#[test]
fn integration_ctr_roundtrip_various_sizes() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x111);
    use rand::RngCore;
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    let ctr = CtrCipher::new(&key);

    for &size in &[0, 1, 15, 16, 31, 32, 33, 100, 1024, 4096] {
        let mut data = vec![0u8; size];
        rng.fill_bytes(&mut data);
        let original = data.clone();
        let nonce = [0x42u8; 16];

        ctr.encrypt(&nonce, &mut data);
        ctr.decrypt(&nonce, &mut data);
        assert_eq!(data, original, "CTR roundtrip failed for size {}", size);
    }
}

#[test]
fn integration_gcm_roundtrip_with_aad() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x222);
    use rand::RngCore;
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    let gcm = SuperGcm::new(&key);

    for _ in 0..20 {
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let mut aad = vec![0u8; 50];
        rng.fill_bytes(&mut aad);
        let mut pt = vec![0u8; 200];
        rng.fill_bytes(&mut pt);
        let original = pt.clone();

        let tag = gcm.encrypt(&nonce, &aad, &mut pt);
        gcm.decrypt(&nonce, &aad, &mut pt, &tag).unwrap();
        assert_eq!(pt, original);
    }
}

#[test]
fn integration_xts_disk_encryption() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x333);
    use rand::RngCore;
    let mut k1 = [0u8; 64];
    let mut k2 = [0u8; 64];
    rng.fill_bytes(&mut k1);
    rng.fill_bytes(&mut k2);
    let xts = XtsCipher::new(&k1, &k2);

    // Simulate encrypting several sectors of a disk
    for sector in 0..10u128 {
        let mut data = vec![0u8; 4096]; // 4 KB sector
        rng.fill_bytes(&mut data);
        let original = data.clone();

        xts.encrypt_sector(sector, &mut data);
        assert_ne!(data, original);
        xts.decrypt_sector(sector, &mut data);
        assert_eq!(data, original);
    }

    // Non-block-aligned sector with ciphertext stealing
    let mut partial = vec![0u8; 4127]; // 4096 + 31
    rng.fill_bytes(&mut partial);
    let original = partial.clone();
    xts.encrypt_sector(100, &mut partial);
    xts.decrypt_sector(100, &mut partial);
    assert_eq!(partial, original);
}

#[test]
fn integration_cbc_roundtrip() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x444);
    use rand::RngCore;
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    let cbc = CbcCipher::new(&key);

    for &size in &[1, 16, 31, 32, 100, 500] {
        let mut iv = [0u8; 32];
        rng.fill_bytes(&mut iv);
        let pt = vec![0xABu8; size];
        let ct = cbc.encrypt(&iv, &pt);
        let recovered = cbc.decrypt(&ct).unwrap();
        assert_eq!(recovered, pt, "CBC roundtrip failed for size {}", size);
    }
}

#[test]
fn integration_kem_keygen_encap_decap() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x555);
    for _ in 0..10 {
        let (pk, sk) = kem::keygen(&mut rng);
        let (ct, ss_enc) = kem::encapsulate(&pk, &mut rng);
        let ss_dec = kem::decapsulate(&sk, &ct);
        assert_eq!(ss_enc, ss_dec, "KEM shared secret mismatch");
    }
}

#[test]
fn integration_hybrid_full_cycle() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x666);
    let (pk, sk) = kem::keygen(&mut rng);

    for size in [0, 1, 100, 1024, 16384] {
        let plaintext = vec![0x5Au8; size];
        let aad = b"integration test aad";
        let original = plaintext.clone();

        let ct = hybrid::hybrid_encrypt(&pk, aad, &plaintext, &mut rng);
        let pt = hybrid::hybrid_decrypt(&sk, aad, &ct).unwrap();
        assert_eq!(pt, original, "Hybrid roundtrip failed for size {}", size);
    }
}

#[test]
fn integration_hybrid_tamper_detection() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x777);
    let (pk, sk) = kem::keygen(&mut rng);
    let plaintext = b"Tamper-resistant hybrid message.";
    let mut ct = hybrid::hybrid_encrypt(&pk, b"aad", plaintext, &mut rng);

    // Flip a bit in the GCM ciphertext
    ct.gcm_ct[0] ^= 0x01;
    let result = hybrid::hybrid_decrypt(&sk, b"aad", &ct);
    assert!(result.is_err(), "Tampered hybrid ciphertext should be rejected");
}

#[test]
fn integration_modes_produce_different_ciphertexts() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x888);
    use rand::RngCore;
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);

    let mut pt = [0u8; 64];
    rng.fill_bytes(&mut pt);

    let mut ctr_ct = pt;
    CtrCipher::new(&key).encrypt(&[0u8; 16], &mut ctr_ct);

    let gcm = SuperGcm::new(&key);
    let mut gcm_ct = pt;
    let _tag = gcm.encrypt(&[0u8; 12], b"", &mut gcm_ct);

    // Different modes should produce different ciphertexts
    assert_ne!(ctr_ct, gcm_ct);
    assert_ne!(ctr_ct, pt);
    assert_ne!(gcm_ct, pt);
}

#[test]
fn integration_large_data_throughput() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x999);
    use rand::RngCore;
    let mut key = [0u8; 64];
    rng.fill_bytes(&mut key);
    let gcm = SuperGcm::new(&key);

    // 1 MB of data
    let mut data = vec![0u8; 1024 * 1024];
    rng.fill_bytes(&mut data);
    let original = data.clone();

    let tag = gcm.encrypt(&[0u8; 12], b"large", &mut data);
    gcm.decrypt(&[0u8; 12], b"large", &mut data, &tag).unwrap();
    assert_eq!(data, original);
}