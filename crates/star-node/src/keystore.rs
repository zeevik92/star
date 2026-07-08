//! Minimal on-disk key storage for the dev/single-node setup.
//!
//! This is deliberately *not* the production wallet story (M3): seeds are
//! stored as plain hex on disk with no passphrase encryption. That's fine
//! for a local devnet you generate and throw away, but must never be
//! reused once `star-wallet` lands with Argon2 + AES-GCM encrypted
//! keystores and `zeroize`d key material.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use star_crypto::KeyPair;
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize)]
struct StoredKey {
    address: String,
    public_key: String,
    seed: String,
}

pub fn keys_dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("keys")
}

pub fn key_path(data_dir: &Path, label: &str) -> std::path::PathBuf {
    keys_dir(data_dir).join(format!("{label}.json"))
}

/// Generate a new keypair and persist it under `<data_dir>/keys/<label>.json`.
/// Refuses to overwrite an existing key with the same label.
pub fn generate(data_dir: &Path, label: &str) -> Result<KeyPair> {
    let dir = keys_dir(data_dir);
    fs::create_dir_all(&dir)?;
    let path = key_path(data_dir, label);
    if path.exists() {
        bail!("key '{label}' already exists at {}", path.display());
    }

    let keypair = KeyPair::generate();
    let stored = StoredKey {
        address: hex::encode(keypair.address().0),
        public_key: hex::encode(keypair.public_key().0),
        seed: hex::encode(keypair.to_seed_bytes()),
    };
    fs::write(&path, serde_json::to_string_pretty(&stored)?)?;
    Ok(keypair)
}

pub fn load(data_dir: &Path, label: &str) -> Result<KeyPair> {
    let path = key_path(data_dir, label);
    let contents = fs::read_to_string(&path)
        .with_context(|| format!("no key named '{label}' found at {}", path.display()))?;
    let stored: StoredKey = serde_json::from_str(&contents)?;
    let seed_bytes = hex::decode(&stored.seed)?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("corrupt key file for '{label}': seed is not 32 bytes"))?;
    Ok(KeyPair::from_seed(&seed))
}

pub fn load_or_generate(data_dir: &Path, label: &str) -> Result<KeyPair> {
    if key_path(data_dir, label).exists() {
        load(data_dir, label)
    } else {
        generate(data_dir, label)
    }
}
