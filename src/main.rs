//! Bitcoin Private Key to Address Derivation Demo
//!
//! This program demonstrates the cryptographic pipeline used in Bitcoin:
//! 1. Generate a random 256-bit private key
//! 2. Derive the public key via elliptic curve multiplication (secp256k1)
//! 3. Hash the public key: SHA-256 → RIPEMD-160
//! 4. Encode as a Base58Check address
//!
//! This illustrates why brute-forcing is impossible:
//! - 2^256 ≈ 10^77 possible keys
//! - Even at 1 billion keys/second, checking all would take ~10^60 years

use rayon::prelude::*;
use ripemd::Ripemd160;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Network type for address encoding
#[derive(Clone, Copy)]
enum Network {
    Mainnet, // Version byte 0x00, addresses start with '1'
    Testnet, // Version byte 0x6f, addresses start with 'm' or 'n'
}

/// Derives a Bitcoin address from a 32-byte private key
fn private_key_to_address(private_key: &[u8; 32], network: Network) -> String {
    let secp = Secp256k1::new();

    // Step 1: Create secret key from raw bytes
    let secret_key = SecretKey::from_slice(private_key).expect("32 bytes, within curve order");

    // Step 2: Derive public key via elliptic curve multiplication
    // This is the one-way function: private_key * G = public_key
    // where G is the generator point on secp256k1
    let public_key = PublicKey::from_secret_key(&secp, &secret_key);

    // Step 3: Get the compressed public key (33 bytes)
    // Format: 0x02/0x03 prefix + 32-byte X coordinate
    let public_key_bytes = public_key.serialize(); // compressed form

    // Step 4: SHA-256 hash of public key
    let sha256_hash = Sha256::digest(&public_key_bytes);

    // Step 5: RIPEMD-160 hash of the SHA-256 hash
    // This gives us the 20-byte "hash160" (public key hash)
    let ripemd160_hash = Ripemd160::digest(&sha256_hash);

    // Step 6: Add version byte (0x00 for mainnet, 0x6f for testnet)
    let version_byte = match network {
        Network::Mainnet => 0x00,
        Network::Testnet => 0x6f,
    };
    let mut versioned_payload = vec![version_byte];
    versioned_payload.extend_from_slice(&ripemd160_hash);

    // Step 7: Calculate checksum (first 4 bytes of double SHA-256)
    let checksum_full = Sha256::digest(&Sha256::digest(&versioned_payload));
    let checksum = &checksum_full[0..4];

    // Step 8: Append checksum and encode as Base58
    versioned_payload.extend_from_slice(checksum);
    bs58::encode(versioned_payload).into_string()
}

/// Generate a random 256-bit private key
fn generate_random_private_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut key);
    key
}

/// Worker function that generates keys and checks addresses
fn worker(
    counter: Arc<AtomicU64>,
    target_hash160: Option<[u8; 20]>,
    found: Arc<AtomicBool>,
    network: Network,
) {
    let secp = Secp256k1::new();
    let mut local_count = 0u64;

    while !found.load(Ordering::Relaxed) {
        // Generate random private key
        let private_key = generate_random_private_key();

        // Derive public key
        let secret_key = match SecretKey::from_slice(&private_key) {
            Ok(sk) => sk,
            Err(_) => continue, // Invalid key (extremely rare), skip
        };
        let public_key = PublicKey::from_secret_key(&secp, &secret_key);

        // Hash to get address hash (hash160)
        let public_key_bytes = public_key.serialize();
        let sha256_hash = Sha256::digest(&public_key_bytes);
        let ripemd160_hash = Ripemd160::digest(&sha256_hash);

        // Check if we found a match (will never happen - 2^160 search space)
        if let Some(target) = target_hash160 {
            if ripemd160_hash.as_slice() == target {
                // This would be astronomically unlikely - like winning the lottery
                // billions of times in a row
                found.store(true, Ordering::Relaxed);
                let address = private_key_to_address(&private_key, network);
                println!("\n!!! MATCH FOUND (statistically impossible) !!!");
                println!("Private Key: {}", hex::encode(private_key));
                println!("Address: {}", address);

                // Write to file
                let output = format!(
                    "Private Key (hex): {}\nAddress: {}\n",
                    hex::encode(private_key),
                    address
                );
                std::fs::write("found_key.txt", output).ok();
                return;
            }
        }

        local_count += 1;

        // Update global counter periodically to reduce contention
        if local_count % 10000 == 0 {
            counter.fetch_add(10000, Ordering::Relaxed);
        }
    }
}

/// Decode a Bitcoin address to its hash160 (works for mainnet and testnet)
fn address_to_hash160(address: &str) -> Option<[u8; 20]> {
    let decoded = bs58::decode(address).into_vec().ok()?;
    if decoded.len() != 25 {
        return None;
    }

    // Version byte: 0x00 = mainnet, 0x6f = testnet
    let version = decoded[0];
    if version != 0x00 && version != 0x6f {
        return None; // Unknown version
    }

    // Verify checksum (first 4 bytes of double SHA-256)
    let checksum_check = Sha256::digest(&Sha256::digest(&decoded[0..21]));
    if &checksum_check[0..4] != &decoded[21..25] {
        return None; // Invalid checksum
    }

    // Extract the 20-byte hash160
    let mut hash160 = [0u8; 20];
    hash160.copy_from_slice(&decoded[1..21]);
    Some(hash160)
}

fn main() {
    println!("╔════════════════════════════════════════════════════════════════╗");
    println!("║     Bitcoin Private Key → Address Derivation Demo              ║");
    println!("╚════════════════════════════════════════════════════════════════╝");
    println!();

    // Using Mainnet for this demonstration
    let network = Network::Mainnet;

    // Demonstrate the derivation process with a sample key
    println!("=== Derivation Process Demo ===\n");

    let sample_key: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];

    println!("Private Key (hex): {}", hex::encode(sample_key));
    let address = private_key_to_address(&sample_key, network);
    println!("Derived Address:   {} (mainnet)", address);
    println!();

    // Show a few randomly generated key pairs
    println!("=== Random Key Generation Examples ===\n");
    for i in 1..=5 {
        let key = generate_random_private_key();
        let addr = private_key_to_address(&key, network);
        println!("Key {}: {} → {}", i, hex::encode(key), addr);
    }
    println!();

    // Target: User's own testnet address (no real value - testnet coins are free)
    let target_address = "testaddressxxxxxxxxxxxxxxxxxxxxxxxxx";
    let target_hash160 = address_to_hash160(target_address);

    println!("=== Parallel Key Generation Benchmark ===\n");
    match target_hash160 {
        Some(hash) => {
            println!("Target Address: {} (your own mainnet address)", target_address);
            println!("Target Hash160: {}", hex::encode(hash));
        }
        None => {
            println!("Target: None (invalid address provided)");
        }
    }
    println!();

    // Probability calculation
    println!("=== Why This Will Never Find a Match ===");
    println!("Address hash space: 2^160 ≈ 1.46 × 10^48 possible addresses");
    println!("If we check 100,000 keys/second:");
    println!("  Expected time to find: ~4.6 × 10^35 years");
    println!("  Age of universe: ~1.4 × 10^10 years");
    println!("  Ratio: Would take 10^25 universe lifetimes\n");

    let num_threads = rayon::current_num_threads();
    println!("Running with {} threads", num_threads);
    println!("Press Ctrl+C to stop\n");

    let counter = Arc::new(AtomicU64::new(0));
    let found = Arc::new(AtomicBool::new(false));
    let start = Instant::now();

    // Spawn worker threads
    let counter_clone = counter.clone();
    let found_clone = found.clone();
    std::thread::spawn(move || {
        (0..num_threads).into_par_iter().for_each(|_| {
            worker(counter_clone.clone(), target_hash160, found_clone.clone(), network);
        });
    });

    // Progress reporting loop
    let mut last_count = 0u64;
    let mut last_time = start;

    while !found.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_secs(1));

        let current_count = counter.load(Ordering::Relaxed);
        let current_time = Instant::now();

        let total_elapsed = start.elapsed().as_secs_f64();
        let interval_elapsed = current_time.duration_since(last_time).as_secs_f64();
        let interval_keys = current_count - last_count;

        let keys_per_sec = interval_keys as f64 / interval_elapsed;
        let total_keys_per_sec = current_count as f64 / total_elapsed;

        // Calculate how long it would take to search the address space (2^160)
        // This is the hash160 space, which is what we're actually searching
        let address_space: f64 = 2.0_f64.powi(160);
        let years_to_search = address_space / total_keys_per_sec / 60.0 / 60.0 / 24.0 / 365.25;

        // Probability of having found it by now
        let probability = current_count as f64 / address_space;

        println!(
            "Keys checked: {:>12} | Rate: {:>10.0}/s | Avg: {:>10.0}/s",
            current_count, keys_per_sec, total_keys_per_sec
        );
        println!(
            "Probability of match so far: {:.2e} (effectively 0)",
            probability
        );
        println!(
            "Expected time to find match: {:.2e} years",
            years_to_search
        );
        println!(
            "For reference: Age of universe ≈ 1.4×10^10 years\n"
        );

        last_count = current_count;
        last_time = current_time;
    }

    println!("Search complete.");
}
