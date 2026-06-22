//! Basic encryption example using SuperCypher-512 in CTR mode.
//!
//! Demonstrates the simplest usage: encrypt and decrypt a message
//! with a random 512-bit key.

use supercypher::modes::CtrCipher;
use rand::RngCore;

fn main() {
    // Generate a random 512-bit key
    let mut key = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut key);

    // Create a CTR mode cipher
    let cipher = CtrCipher::new(&key);

    // Generate a random 128-bit nonce
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);

    // Our secret message
    let plaintext = b"Hello, World! This message is encrypted with SuperCypher-512 CTR mode.";

    // Encrypt in place
    let mut ciphertext = plaintext.to_vec();
    cipher.encrypt(&nonce, &mut ciphertext);

    println!("Plaintext:  {}", String::from_utf8_lossy(plaintext));
    println!("Ciphertext (hex): {}", hex::encode(&ciphertext));
    println!("Nonce (hex):      {}", hex::encode(&nonce));

    // Decrypt
    cipher.decrypt(&nonce, &mut ciphertext);
    println!("Decrypted:  {}", String::from_utf8_lossy(&ciphertext));

    assert_eq!(&ciphertext, plaintext);
    println!("\nEncryption/decryption roundtrip successful!");
}

// Simple hex encoding (no external dependency needed for example)
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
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
}
