//! Authenticated Encryption with Associated Data (AEAD) example.
//!
//! Demonstrates SuperCypher-512 GCM mode: encryption with integrity
//! protection and associated data authentication.

use supercypher::modes::SuperGcm;
use rand::RngCore;

fn main() {
    // Generate random key and nonce
    let mut key = [0u8; 64];
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut nonce);

    let gcm = SuperGcm::new(&key);

    // Associated data (authenticated but not encrypted)
    let aad = b"protocol=v1, from=alice, to=bob, timestamp=2026-06-21T12:00:00Z";

    // Secret message
    let plaintext = b"Transfer $1,000,000 to account #12345. Authorization code: XYZ-789.";

    // Encrypt
    let mut ciphertext = plaintext.to_vec();
    let tag = gcm.encrypt(&nonce, aad, &mut ciphertext);

    println!("=== SuperCypher-512 GCM AEAD ===");
    println!("AAD:        {}", String::from_utf8_lossy(aad));
    println!("Plaintext:  {}", String::from_utf8_lossy(plaintext));
    println!("Ciphertext (hex): {}", hex_encode(&ciphertext));
    println!("Tag (hex):        {}", hex_encode(&tag));

    // Decrypt with correct AAD
    match gcm.decrypt(&nonce, aad, &mut ciphertext, &tag) {
        Ok(()) => {
            println!("\nDecryption successful!");
            println!("Decrypted: {}", String::from_utf8_lossy(&ciphertext));
        }
        Err(e) => println!("\nDecryption failed: {}", e),
    }

    // Demonstrate tampering detection
    println!("\n=== Tampering Detection ===");
    let mut tampered_ct = ciphertext.clone();
    if !tampered_ct.is_empty() {
        tampered_ct[0] ^= 0xFF;
    }
    match gcm.decrypt(&nonce, aad, &mut tampered_ct, &tag) {
        Ok(()) => println!("ERROR: Tampered message was accepted!"),
        Err(e) => println!("Tampered message correctly rejected: {}", e),
    }

    // Demonstrate AAD mismatch detection
    println!("\n=== AAD Mismatch Detection ===");
    let mut ct2 = ciphertext.clone();
    match gcm.decrypt(&nonce, b"modified aad", &mut ct2, &tag) {
        Ok(()) => println!("ERROR: Wrong AAD was accepted!"),
        Err(e) => println!("Wrong AAD correctly rejected: {}", e),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize]);
        s.push(HEX[(b & 0x0f) as usize]);
    }
    s
}
const HEX: [char; 16] = [
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];
