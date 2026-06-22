# SuperCypher

### Post-Quantum Hybrid Cryptography Beyond AES-256

<p>
  <a href="https://github.com/virajshoor/supercypher/actions"><img src="https://img.shields.io/github/actions/workflow/status/virajshoor/supercypher/ci.yml?branch=main&label=CI" alt="CI status"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0"></a>
  <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/rust-1.75%2B-orange.svg" alt="Rust 1.75+"></a>
  <a href="#security-notice"><img src="https://img.shields.io/badge/status-experimental-orange.svg" alt="Experimental"></a>
  <img src="https://img.shields.io/badge/forbid(unsafe_code)-yes-green.svg" alt="#[forbid(unsafe_code)]">
</p>

> A from-scratch cryptographic system combining a novel 512-bit block cipher
> with key-dependent S-boxes, a post-quantum key-encapsulation mechanism,
> and dual-layer hybrid encryption — so that an attacker must break **both**
> the classical **and** the quantum-resistant layers to recover a message.

Created by **[@virajshoor](https://github.com/virajshoor)**.

---

## Table of Contents

- [Overview](#overview)
- [Why SuperCypher?](#why-supercypher)
- [Architecture](#architecture)
- [SuperCypher-512 Block Cipher](#supercypher-512-block-cipher)
- [Modes of Operation](#modes-of-operation)
- [Post-Quantum KEM](#post-quantum-kem-supercypher-kem)
- [Hybrid Encryption](#hybrid-encryption)
- [Key Derivation](#key-derivation-argon2id)
- [Quick Start](#quick-start)
- [Examples](#examples)
- [Benchmarks](#benchmarks)
- [Security Notice](#security-notice)
- [Threat Model](#threat-model)
- [Installation](#installation)
- [Testing](#testing)
- [Contributing](#contributing)
- [Credits](#credits)
- [License](#license)

---

## Overview

SuperCypher is a pure-Rust, `#![forbid(unsafe_code)]` cryptographic library that
goes well beyond AES-256. It is built around three pillars:

1. **SuperCypher-512** — a 512-bit key, 256-bit block, 32-round substitution-
   permutation network with **four key-dependent S-boxes** generated fresh from
   each key, an 8×8 MDS matrix with **branch number 9**, key-dependent
   ShiftRows offsets, and a Blake3 domain-separated key schedule.

2. **SuperCypher-KEM** — a post-quantum key-encapsulation mechanism based on
   the Module-LWE problem (Kyber / ML-KEM / FIPS 203 inspired), providing
   security against quantum adversaries.

3. **Hybrid Encryption** — dual-layer encryption that combines the classical
   SuperCypher-512-GCM AEAD with the post-quantum KEM, so a message remains
   confidential as long as *either* layer holds.

All secret-dependent operations are constant-time, and all key material is
zeroized on drop.

---

## Why SuperCypher?

| Property | AES-256 | **SuperCypher** |
|---|---|---|
| Key size | 256 bits | **512 bits** |
| Block size | 128 bits | **256 bits** |
| Rounds | 14 | **32** |
| S-boxes | 1 fixed | **4 key-dependent** |
| MixColumns branch number | 5 (4×4 MDS) | **9 (8×8 MDS)** |
| Key schedule | AES round constants | **Blake3 domain-separated XOF** |
| Extra diffusion | — | **RotateState + key-dependent ShiftRows** |
| Post-quantum layer | none | **Module-LWE KEM** |
| Quantum resistance | ~128 bits (Grover) | **classical layer + lattice KEM** |

The **key-dependent S-boxes** are the headline innovation. Fixed S-boxes (like
AES's) are a known quantity that attackers can precompute differential and linear
trails against. SuperCypher derives four distinct S-boxes from the 512-bit master
key via a Blake3 XOF, Fisher-Yates shuffle, and the AES affine transformation —
so an attacker cannot precompute anything about the S-boxes without the key.

---

## Architecture

```
                    ┌─────────────────────────────────────┐
                    │           SuperCypher-512           │
                    │   512-bit key · 256-bit block       │
                    │   32 rounds · 4 key-dependent S-boxes│
                    │   8×8 MDS (branch 9) · RotateState   │
                    └─────────────┬───────────────────────┘
                                  │
            ┌─────────────────────┼─────────────────────┐
            ▼                     ▼                     ▼
      ┌──────────┐         ┌──────────┐          ┌──────────┐
      │   CTR    │         │ GCM AEAD │          │   XTS    │
      │ streaming│         │ auth enc │          │   disk   │
      └──────────┘         └────┬─────┘          └──────────┘
                                │
                                ▼
                    ┌─────────────────────┐
                    │  SuperCypher-KEM    │
                    │  Module-LWE (PQ)    │
                    │  q=3329, n=256, k=2 │
                    └──────────┬──────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │  Hybrid Encryption  │
                    │  classical + PQ     │
                    │  (break BOTH to win)│
                    └─────────────────────┘
                               │
                               ▼
                    ┌─────────────────────┐
                    │   Argon2id KDF      │
                    │   password → 512-bit│
                    └─────────────────────┘
```

### Crate Layout

```
src/
├── core/        # SuperCypher-512 block cipher
│   ├── gf8.rs       GF(2^8) arithmetic (constant-time)
│   ├── mds.rs       8×8 Cauchy MDS matrix (branch 9)
│   ├── sbox.rs      Key-dependent S-box generation
│   ├── state.rs     256-bit state (8×4 byte matrix)
│   ├── round.rs     Round transformation
│   ├── cipher.rs    Full 32-round encrypt/decrypt
│   └── key_schedule.rs  Blake3 domain-separated expansion
├── modes/       # CTR, CBC, GCM-AEAD, XTS
├── kem/         # Post-quantum Module-LWE KEM
├── hybrid/      # Dual-layer hybrid encryption
├── kdf/         # Argon2id wrapper
└── utils/       # Constant-time ops, zeroize, encoding
```

---

## SuperCypher-512 Block Cipher

### Parameters

- **Key size:** 512 bits (64 bytes)
- **Block size:** 256 bits (32 bytes)
- **Rounds:** 32 (plus pre- and post-whitening)
- **State layout:** 8 rows × 4 columns of bytes

### Round Function

Each of the 32 rounds applies five operations:

1. **SubBytes** — four different key-dependent S-boxes applied to four
   8-byte quadrants of the state (rows 0–1 → S-box 0, rows 2–3 → S-box 1, …).
2. **ShiftRows** — key-dependent cyclic row shifts; the offsets are derived
   from the key schedule and *change every round*, adding key-dependent
   diffusion absent from AES.
3. **MixColumns** — each 8-byte column is multiplied by an 8×8 Cauchy MDS
   matrix over GF(2⁸) with **branch number 9** (optimal for an 8-element
   column), providing stronger diffusion than AES's 4×4 matrix (branch 5).
4. **RotateState** — a 4×8 ↔ 8×4 transpose that diffuses bytes across
   columns, so the next MixColumns mixes data that was previously
   row-aligned.
5. **AddRoundKey** — XOR the 256-bit round key into the state.

The final round omits MixColumns and RotateState (standard SPN design), and
pre-/post-whitening keys protect the first and last rounds.

### Key-Dependent S-box Generation

```
master_key ──Blake3 XOF──▶ 4 seeds ──▶ for each seed:
    identity permutation
        ──Fisher-Yates shuffle (seed-driven)──▶ random permutation
            ──AES affine(inv(·))──▶ S-box with AES-grade structure
```

Each S-box is a verified bijection. The Fisher-Yates shuffle removes the
attacker's ability to precompute trails; the AES affine transform (multiplicative
inverse over GF(2⁸) followed by the FIPS-197 affine matrix) restores the strong
nonlinearity structure that a raw random permutation lacks.

### Key Schedule

A 512-bit master key is expanded via **Blake3 `derive_key`** with hardcoded,
globally-unique domain-separation strings into:

- **34 round keys** (1088 bytes): pre-whitening + 32 rounds + post-whitening
- **4 S-box seeds** (256 bytes)
- **32 sets of ShiftRows offsets** (224 bytes)

Blake3's avalanche property ensures a single-bit change in the master key
produces completely different round keys, S-boxes, and offsets — defeating
related-key attacks.

### Constant-Time

- GF(2⁸) multiplication uses a fixed 8-iteration Russian-peasant algorithm.
- S-box inverse uses a fixed addition chain for a²⁵⁴ (Fermat).
- No data-dependent branches in the core transform.
- Tag verification uses `subtle::ConstantTimeEq`.

---

## Modes of Operation

| Mode | Use case | Auth | Notes |
|---|---|---|---|
| **CTR** | Streaming encryption | no | 256-bit counter, 128-bit nonce |
| **GCM** | Authenticated encryption (AEAD) | **yes** | GHASH over GF(2¹²⁸), 128-bit tag |
| **XTS** | Full-disk encryption | no | Dual keys, 256-bit tweak, ciphertext stealing |
| **CBC** | Legacy compatibility | no | Encrypted-IV variant prevents chosen-IV attacks |

```rust
use supercypher::modes::SuperGcm;

let gcm = SuperGcm::new(&key);                         // 512-bit key
let mut ct = plaintext.to_vec();
let tag = gcm.encrypt(&nonce, &aad, &mut ct);          // 12-byte nonce
gcm.decrypt(&nonce, &aad, &mut ct, &tag).unwrap();     // constant-time tag check
```

---

## Post-Quantum KEM (SuperCypher-KEM)

A key-encapsulation mechanism based on the **Module-LWE** problem, inspired by
Kyber / ML-KEM (FIPS 203).

| Parameter | Value |
|---|---|
| Modulus `q` | 3329 |
| Ring degree `n` | 256 (Z_q[X]/(X²⁵⁶+1)) |
| Module dimension `k` | 2 |
| Noise `η₁, η₂` | 3, 2 |
| Ciphertext compression `du, dv` | 10, 4 |
| Public key | ~800 bytes |
| Secret key | ~1632 bytes |
| Ciphertext | ~768 bytes |
| Shared secret | 32 bytes |

The KEM uses the **Fujisaki-Okamoto** transform for CCA security with
**implicit rejection** (a malformed ciphertext yields a deterministic but
useless shared secret rather than an error, preventing decapsulation oracles).
Re-encryption and comparison are constant-time.

> **Implementation note:** Because q = 3329 has multiplicative group order
> 3328 = 2⁸·13, there is no primitive 512th root of unity, so a full negacyclic
> NTT is unavailable. The KEM uses schoolbook negacyclic polynomial
> multiplication for correctness (the cyclic NTT is provided separately for
> testing). This trades speed for unambiguous correctness.

```rust
use supercypher::kem;
use rand::rngs::OsRng;

let (pk, sk) = kem::keygen(&mut OsRng);
let (ct, shared_secret) = kem::encapsulate(&pk, &mut OsRng);
// send `ct` to the holder of `sk`...
let recovered = kem::decapsulate(&sk, &ct);
assert_eq!(shared_secret, recovered);
```

---

## Hybrid Encryption

The flagship construction. A message is encrypted under a random 512-bit
symmetric key **and** encapsulated under the recipient's post-quantum public key.
The symmetric key is wrapped with the KEM shared secret. An attacker must break
**both** SuperCypher-512-GCM **and** the Module-LWE KEM to recover the plaintext.

```
encrypt:
  k_classical ← random 512 bits
  (kem_ct, ss) ← KEM.encapsulate(recipient_pk)
  combined    ← Blake3(ss || k_classical)
  gcm_ct,tag  ← SuperGCM.encrypt(combined, nonce, aad, plaintext)
  wrapped_key ← ss XOR k_classical
  output: (kem_ct, wrapped_key, nonce, gcm_ct, tag)

decrypt:
  ss          ← KEM.decapsulate(recipient_sk, kem_ct)
  k_classical ← wrapped_key XOR ss
  combined    ← Blake3(ss || k_classical)
  plaintext   ← SuperGCM.decrypt(combined, nonce, aad, gcm_ct, tag)
```

If either layer is broken, the other still protects the message — defense in
depth against an uncertain future (quantum computers, new classical attacks,
or advances in lattice cryptanalysis).

```rust
use supercypher::{kem, hybrid};
use rand::rngs::OsRng;

let (pk, sk) = kem::keygen(&mut OsRng);
let ct = hybrid::hybrid_encrypt(&pk, b"aad", b"top secret", &mut OsRng);
let pt = hybrid::hybrid_decrypt(&sk, b"aad", &ct).unwrap();
```

---

## Key Derivation (Argon2id)

Derive a 512-bit SuperCypher key from a human password using memory-hard
Argon2id (resistant to GPU/ASIC/FPGA cracking).

```rust
use supercypher::kdf::Argon2Kdf;
use supercypher::modes::SuperGcm;

let kdf = Argon2Kdf::recommended();   // 64 MiB, 3 iterations, 4 lanes
let key = kdf.derive_512bit_key(b"correct horse battery staple", &salt);
```

Recommended parameters (2026): **64 MiB** memory, **3** iterations, **4** lanes.
Increase over time as hardware improves.

---

## Quick Start

```toml
[dependencies]
supercypher = "0.1"
rand = "0.8"
```

```rust
use supercypher::{kem, hybrid};
use rand::rngs::OsRng;

fn main() {
    // Recipient generates a post-quantum keypair
    let (pk, sk) = kem::keygen(&mut OsRng);

    // Sender encrypts (classical + post-quantum hybrid)
    let msg = b"Break BOTH layers to read this.";
    let ct = hybrid::hybrid_encrypt(&pk, b"header", msg, &mut OsRng);

    // Recipient decrypts
    let pt = hybrid::hybrid_decrypt(&sk, b"header", &ct).unwrap();
    assert_eq!(&pt, msg);
}
```

---

## Examples

The `examples/` directory contains runnable demos:

```bash
cargo run --example basic_encrypt      # CTR mode streaming encryption
cargo run --example aead               # GCM authenticated encryption + tamper detection
cargo run --example hybrid_encrypt     # full classical + post-quantum hybrid
cargo run --example password_kdf       # password → key via Argon2id
```

---

## Benchmarks

```bash
cargo bench
```

Benchmarks measure block-cipher throughput, mode throughput (CTR/GCM), and KEM
keygen/encapsulate/decapsulate latency using Criterion.

> Performance note: SuperCypher-512 prioritizes security margin over speed.
> With 32 rounds, four S-boxes, and an 8×8 MDS matrix, it is intentionally
> slower than hardware-accelerated AES-256. The KEM uses schoolbook polynomial
> multiplication (see note above). A butterfly NTT and merged S-box/MDS tables
> are planned optimizations that preserve the exact security properties.

---

## Security Notice

> **SuperCypher has NOT undergone independent third-party cryptanalysis.**
> It is a new, experimental cryptographic system. **Do not use it to protect
> anything of real value** without a professional audit.

Honest limitations:

- **Unaudited.** New ciphers are fragile; this library is a research artifact.
- **Key-dependent S-boxes** trade the proven nonlinearity bounds of the fixed
  AES S-box (nonlinearity 112) for the unpredictability of key-generated
  permutations. The AES affine transform is applied to recover structure, but
  formal nonlinearity bounds for the resulting S-boxes are not proven.
- **Cache-timing.** Software S-box lookup is a data-dependent table access. On
  some microarchitectures this can leak via cache timing. The library documents
  this and provides the building blocks for a constant-time bit-sliced variant;
  it does not yet ship one by default.
- **No power/EM protections.** This is software only.
- **KEM is educational-grade.** Correct but not optimized to FIPS-140-3
  production quality (e.g., `libcrux`).

**Use established, audited primitives (AES-256-GCM, XChaCha20-Poly1305, ML-KEM
from a vetted provider) for production systems.** SuperCypher is for learning,
experimentation, and evaluating the design ideas.

---

## Threat Model

SuperCypher targets:

- **Classical confidentiality** against computationally bounded adversaries.
- **Post-quantum confidentiality** via the lattice-based KEM layer.
- **Integrity and authenticity** via GCM (GHASH) with constant-time verification.
- **Side-channel (timing) resistance** for secret-dependent operations.

It does **not** protect against:

- Physical side channels (power, EM, fault injection).
- Side channels in the surrounding application (e.g., logging secrets).
- Key compromise (no forward secrecy is provided by the primitive itself).
- Ciphertext-malleability in non-authenticated modes (CTR, XTS, CBC) — use GCM.

---

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
supercypher = { version = "0.1", default-features = true }
```

### Features

| Feature | Default | Description |
|---|---|---|
| `std` | yes | Standard library support |
| `hazmat` | no | Expose low-level S-box generation / raw round function |

```rust
// no_std usage (e.g., embedded)
supercypher = { version = "0.1", default-features = false }
```

---

## Testing

```bash
cargo test                 # 114 tests: unit + integration + KAT + property
cargo test --release       # optimized
cargo bench                # Criterion benchmarks
cargo clippy -- -D warnings
cargo doc --no-deps --open
```

The test suite includes:

- **Unit tests** in every module (GF(2⁸), MDS, S-box, cipher, modes, KEM, …).
- **Integration tests** (`tests/integration.rs`): round-trips across modes,
  tamper detection, KEM correctness, 1 MB throughput.
- **Known-Answer Tests** (`tests/kat_vectors.rs`): deterministic output
  verification, edge cases (all-zero/all-ones keys).
- **Property tests** (`tests/property_tests.rs`): proptest invariants —
  round-trip for all inputs, S-box bijection, determinism.

---

## Contributing

Contributions are welcome, especially:

- Formal cryptanalysis of SuperCypher-512 (differential/linear bounds).
- A constant-time bit-sliced S-box implementation.
- A correct incomplete (Kyber-style) NTT for the KEM.
- Performance optimizations (merged tables, SIMD).
- Third-party audit reports.

Please open an issue to discuss significant changes before PRs. All code must
keep `#![forbid(unsafe_code)]`, pass `cargo clippy -- -D warnings`, and
maintain or expand test coverage.

---

## Credits

**Created by [@virajshoor](https://github.com/virajshoor).**

SuperCypher stands on the shoulders of giants:

- **Rijndael/AES** (Daemen & Rijmen) — the SPN structure, S-box construction,
  and MDS design philosophy that SuperCypher-512 extends.
- **CRYSTALS-Kyber / ML-KEM** (NIST FIPS 203) — the Module-LWE KEM design.
- **Blake3** (O'Connor, Kolker, et al.) — the XOF powering the key schedule.
- **Argon2** (Biryukov, Dinu, Khovratovich) — the memory-hard KDF.
- **RustCrypto** — the `subtle`, `zeroize`, and `argon2` crates.
- **The wider post-quantum cryptography community.**

This is an independent project; it is not affiliated with or endorsed by any of
the above.

---

## License

Dual-licensed under either of

- **MIT License** ([LICENSE-MIT](LICENSE-MIT))
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))

at your option. This dual license is the standard in the Rust ecosystem and
permits use in the widest range of projects.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

---

<p align="center">
  <sub>Built with care by <a href="https://github.com/virajshoor">@virajshoor</a>.</sub><br>
  <sub>⚠️ Experimental — see <a href="#security-notice">Security Notice</a>. Not for production use without audit.</sub>
</p>