//! Stable-Rust benchmark baseline for archive content verification.
//!
//! These tests measure digest throughput over representative payload sizes.
//! They are useful for regression baselines, but are not a replacement for
//! a statistically rigorous benchmarking framework.

use std::hint::black_box;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

const ITERATIONS: usize = 32;
const PAYLOAD_SIZES: &[usize] = &[
    4 * 1024,
    64 * 1024,
    1024 * 1024,
    8 * 1024 * 1024,
];

fn make_payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| ((index.wrapping_mul(31) + 17) % 256) as u8)
        .collect()
}

fn measure<F>(
    algorithm: &str,
    payload: &[u8],
    iterations: usize,
    mut hash: F,
) -> Duration
where
    F: FnMut(&[u8]) -> Vec<u8>,
{
    let start = Instant::now();

    for _ in 0..iterations {
        let digest = hash(black_box(payload));
        black_box(digest);
    }

    let elapsed = start.elapsed();

    let total_bytes = payload.len().saturating_mul(iterations);
    let seconds = elapsed.as_secs_f64();

    let throughput_mib_s = if seconds > 0.0 {
        total_bytes as f64 / seconds / (1024.0 * 1024.0)
    } else {
        0.0
    };

    println!(
        "{algorithm:>8} | {:>9} bytes | {:>3} iterations | \
         {:>10.3?} | {:>10.2} MiB/s",
        payload.len(),
        iterations,
        elapsed,
        throughput_mib_s
    );

    elapsed
}

fn sha256_digest(payload: &[u8]) -> Vec<u8> {
    Sha256::digest(payload).to_vec()
}

fn blake3_digest(payload: &[u8]) -> Vec<u8> {
    blake3::hash(payload).as_bytes().to_vec()
}

#[test]
fn benchmark_archive_content_hashing() {
    println!();
    println!("VERITAS-RS archive content hashing benchmark");
    println!("Algorithm | Payload   | Iterations | Elapsed    | Throughput");
    println!("-------------------------------------------------------------");

    for &size in PAYLOAD_SIZES {
        let payload = make_payload(size);

        let sha256 = measure(
            "SHA-256",
            &payload,
            ITERATIONS,
            sha256_digest,
        );

        let blake3 = measure(
            "BLAKE3",
            &payload,
            ITERATIONS,
            blake3_digest,
        );

        assert!(
            !sha256.is_zero(),
            "SHA-256 benchmark did not execute"
        );

        assert!(
            !blake3.is_zero(),
            "BLAKE3 benchmark did not execute"
        );
    }
}

#[test]
fn benchmark_digest_outputs_are_deterministic() {
    let payload = make_payload(1024 * 1024);

    let sha_first = sha256_digest(&payload);
    let sha_second = sha256_digest(&payload);

    let blake_first = blake3_digest(&payload);
    let blake_second = blake3_digest(&payload);

    assert_eq!(sha_first, sha_second);
    assert_eq!(blake_first, blake_second);

    assert_eq!(sha_first.len(), 32);
    assert_eq!(blake_first.len(), 32);
}
