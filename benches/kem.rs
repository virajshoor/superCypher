use criterion::{black_box, criterion_group, criterion_main, Criterion};
use supercypher::kem::{keygen, encapsulate, decapsulate};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

fn bench_kem_keygen(c: &mut Criterion) {
    c.bench_function("kem_keygen", |b| {
        b.iter(|| {
            let mut rng = ChaCha20Rng::seed_from_u64(0x42);
            keygen(black_box(&mut rng))
        })
    });
}

fn bench_kem_encap_decap(c: &mut Criterion) {
    let mut rng = ChaCha20Rng::seed_from_u64(0x42);
    let (pk, sk) = keygen(&mut rng);

    c.bench_function("kem_encapsulate", |b| {
        b.iter(|| {
            let mut rng = ChaCha20Rng::seed_from_u64(0x43);
            encapsulate(black_box(&pk), black_box(&mut rng))
        })
    });

    let (ct, _ss) = encapsulate(&pk, &mut rng);
    c.bench_function("kem_decapsulate", |b| {
        b.iter(|| {
            decapsulate(black_box(&sk), black_box(&ct))
        })
    });
}

criterion_group!(benches, bench_kem_keygen, bench_kem_encap_decap);
criterion_main!(benches);
