use criterion::{black_box, criterion_group, criterion_main, Criterion};
use supercypher::core::SuperCypher512;

fn bench_encrypt_block(c: &mut Criterion) {
    let key = [0x42u8; 64];
    let cipher = SuperCypher512::new(&key);
    let mut block = [0x00u8; 32];

    c.bench_function("encrypt_block", |b| {
        b.iter(|| {
            cipher.encrypt_block(black_box(&mut block));
        })
    });
}

fn bench_decrypt_block(c: &mut Criterion) {
    let key = [0x42u8; 64];
    let cipher = SuperCypher512::new(&key);
    let mut block = [0x00u8; 32];
    cipher.encrypt_block(&mut block);

    c.bench_function("decrypt_block", |b| {
        b.iter(|| {
            cipher.decrypt_block(black_box(&mut block));
        })
    });
}

criterion_group!(benches, bench_encrypt_block, bench_decrypt_block);
criterion_main!(benches);
