//! Hybrid encryption example: classical + post-quantum dual-layer security.
//!
//! Demonstrates the full hybrid encryption flow where a message is protected
//! by both SuperCypher-512-GCM (classical) and ML-KEM (post-quantum).
//! An attacker must break BOTH layers to recover the plaintext.

use supercypher::hybrid::{hybrid_decrypt, hybrid_encrypt};
use supercypher::kem::keygen;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

fn main() {
    println!("=== SuperCypher Hybrid Encryption ===");
    println!("Dual-layer: Classical (SuperCypher-512-GCM) + Post-Quantum (ML-KEM)\n");

    // Generate recipient's post-quantum keypair
    let mut rng = ChaCha20Rng::from_entropy();
    println!("Generating ML-KEM post-quantum keypair...");
    let (pq_pk, pq_sk) = keygen(&mut rng);
    println!("  Public key size:  ~800 bytes");
    println!("  Secret key size:  ~1632 bytes\n");

    // The message to encrypt
    let plaintext = b"This message is protected by TWO independent layers of encryption:\n\
                      1. SuperCypher-512-GCM (classical, 512-bit key, 32 rounds)\n\
                      2. ML-KEM (post-quantum, Module-LWE, NIST Security Level 1)\n\
                      Even if quantum computers break one layer, the other still protects the data.";

    let aad = b"protocol=v2, session=hybrid-demo";

    println!("Plaintext ({} bytes):", plaintext.len());
    println!("  {}", String::from_utf8_lossy(plaintext));
    println!();

    // Encrypt
    println!("Encrypting with hybrid scheme...");
    let ct = hybrid_encrypt(&pq_pk, aad, plaintext, &mut rng);

    println!("Hybrid ciphertext components:");
    println!("  KEM ciphertext:  ~768 bytes");
    println!("  Wrapped key:     64 bytes");
    println!("  Nonce:           12 bytes");
    println!("  GCM ciphertext:  {} bytes", ct.gcm_ct.len());
    println!("  GCM tag:         16 bytes");
    println!("  Total overhead:  ~{} bytes\n", 768 + 64 + 12 + 16);

    // Decrypt
    println!("Decrypting...");
    match hybrid_decrypt(&pq_sk, aad, &ct) {
        Ok(decrypted) => {
            println!("Decryption successful!");
            println!("Decrypted message matches original: {}", decrypted == plaintext);
        }
        Err(e) => {
            println!("Decryption failed: {}", e);
        }
    }

    // Demonstrate security property: wrong key fails
    println!("\n=== Security Demonstration ===");
    println!("Attempting decryption with a DIFFERENT recipient's key...");

    let (_other_pk, other_sk) = keygen(&mut rng);
    match hybrid_decrypt(&other_sk, aad, &ct) {
        Ok(_) => println!("ERROR: Wrong key should have failed!"),
        Err(e) => println!("Correctly rejected: {}", e),
    }

    println!("\nHybrid encryption provides defense-in-depth:");
    println!("  - Classical security: SuperCypher-512 (beyond AES-256)");
    println!("  - Post-quantum security: ML-KEM (lattice-based)");
    println!("  - Both layers must be broken to compromise the message");
}
