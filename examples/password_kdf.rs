//! Password-based key derivation example.
//!
//! Demonstrates deriving a 512-bit SuperCypher key from a human-memorable
//! password using Argon2id (memory-hard KDF).

use supercypher::kdf::Argon2Kdf;
use supercypher::modes::SuperGcm;
use rand::RngCore;

fn main() {
    println!("=== SuperCypher Password-Based Encryption ===\n");

    // Create Argon2id KDF with recommended parameters
    let kdf = Argon2Kdf::recommended();
    println!("Argon2id parameters:");
    println!("  Algorithm:  Argon2id (hybrid Argon2d + Argon2i)");
    println!("  Memory:     64 MiB (resistant to GPU/ASIC attacks)");
    println!("  Iterations: 3");
    println!("  Parallelism: 4 lanes\n");

    // User's password
    let password = b"correct horse battery staple";
    println!("Password: \"{}\"", String::from_utf8_lossy(password));

    // Generate a random salt (must be stored alongside ciphertext)
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    println!("Salt (hex): {}", hex_encode(&salt));

    // Derive 512-bit key from password
    println!("\nDeriving 512-bit key (this takes ~0.1-0.5 seconds with 64 MiB)...");
    let key = kdf.derive_512bit_key(password, &salt);
    println!("Derived key (hex): {}...", &hex_encode(&key[..16]));

    // Use the derived key for AEAD encryption
    let gcm = SuperGcm::new(&key);
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);

    let plaintext = b"Secret data encrypted with a password-derived key.";
    let aad = b"file=vacation_photos.zip";

    let mut ciphertext = plaintext.to_vec();
    let tag = gcm.encrypt(&nonce, aad, &mut ciphertext);

    println!("\nEncryption successful!");
    println!("  Ciphertext: {} bytes", ciphertext.len());
    println!("  Tag:        {} bytes", tag.len());

    // Decrypt with same password
    println!("\nDecrypting with correct password...");
    let key2 = kdf.derive_512bit_key(password, &salt);
    let gcm2 = SuperGcm::new(&key2);
    match gcm2.decrypt(&nonce, aad, &mut ciphertext.clone(), &tag) {
        Ok(()) => println!("Decryption successful! Message: {}",
            String::from_utf8_lossy(&ciphertext)),
        Err(e) => println!("Decryption failed: {}", e),
    }

    // Wrong password fails
    println!("\nDecrypting with WRONG password...");
    let wrong_key = kdf.derive_512bit_key(b"wrong password", &salt);
    let gcm3 = SuperGcm::new(&wrong_key);
    match gcm3.decrypt(&nonce, aad, &mut ciphertext.clone(), &tag) {
        Ok(()) => println!("ERROR: Wrong password should have failed!"),
        Err(e) => println!("Correctly rejected: {}", e),
    }

    println!("\nPassword-based encryption provides:");
    println!("  - Memory-hard key derivation (resists GPU/ASIC/FPGA)");
    println!("  - Salt ensures unique keys even with same password");
    println!("  - 512-bit output keys for full SuperCypher-512 security");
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
