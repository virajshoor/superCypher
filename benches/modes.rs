use criterion::{black_box, criterion_group, criterion_main, Criterion};
use supercypher::modes::{CtrCipher, SuperGcm};

fn bench_ctr_1kb(c: &mut Criterion) {
    let key = [0x42u8; 64];
    let ctr = CtrCipher::new(&key);
    let nonce = [0x01u8; 16];
    let mut data = vec![0u8; 1024];

    c.bench_function("ctr_1kb", |b| {
        b.iter(|| {
            ctr.encrypt(black_box(&nonce), black_box(&mut data));
        })
    });
}

fn bench_gcm_1kb(c: &mut Criterion) {
    let key = [0x42u8; 64];
    let gcm = SuperGcm::new(&key);
    let nonce = [0x01u8; 12];
    let aad = b"benchmark aad";
    let mut data = vec![0u8; 1024];

    c.bench_function("gcm_encrypt_1kb", |b| {
        b.iter(|| {
            gcm.encrypt(black_box(&nonce), black_box(aad), black_box(&mut data));
        })
    });
}

criterion_group!(benches, bench_ctr_1kb, bench_gcm_1kb);
criterion_main!(benches);
