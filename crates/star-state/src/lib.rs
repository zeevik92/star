//! Account state on top of `star-storage`.
//!
//! v1 uses a simplified Merkle structure: accounts are stored directly in
//! RocksDB keyed by address (already a uniformly-distributed BLAKE3 digest,
//! so no extra hashing is needed to get a well-sorted key space), and the
//! state root is computed by folding every account's `(address, encoding)`
//! pair in key order through BLAKE3. That's O(n) per root computation,
//! which is fine at devnet scale; a real incremental Jellyfish Merkle Tree
//! (with O(log n) updates and inclusion proofs for light clients) is
//! deferred to a later milestone, as called out in the project plan.
//!
//! Changes go through a [`StateDelta`] overlay first — nothing touches
//! RocksDB until [`StateDelta::commit`] is called — so a proposed-but-not-
//! yet-finalized block can be discarded without corrupting committed state.

use star_storage::{Store, WriteOp, CF_STATE};
use star_types::{Account, Address, Hash};
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StateError {
    #[error(transparent)]
    Storage(#[from] star_storage::StorageError),
    #[error("failed to decode account: {0}")]
    Decode(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, StateError>;

#[derive(Clone)]
pub struct State {
    store: Store,
}

impl State {
    pub fn new(store: Store) -> State {
        State { store }
    }

    pub fn get_account(&self, address: &Address) -> Result<Account> {
        match self.store.get(CF_STATE, &address.0)? {
            Some(bytes) => Ok(borsh::from_slice(&bytes)?),
            None => Ok(Account::empty()),
        }
    }

    /// The current committed state root.
    pub fn root(&self) -> Result<Hash> {
        let committed = self.store.iter_all(CF_STATE)?;
        Ok(fold_root(committed.into_iter()))
    }

    pub fn begin_delta(&self) -> StateDelta<'_> {
        StateDelta {
            state: self,
            overlay: BTreeMap::new(),
        }
    }
}

/// A pending set of account writes, applied over a [`State`] snapshot but
/// not yet persisted.
pub struct StateDelta<'a> {
    state: &'a State,
    overlay: BTreeMap<Address, Account>,
}

impl<'a> StateDelta<'a> {
    pub fn get_account(&self, address: &Address) -> Result<Account> {
        if let Some(account) = self.overlay.get(address) {
            return Ok(account.clone());
        }
        self.state.get_account(address)
    }

    pub fn set_account(&mut self, address: Address, account: Account) {
        self.overlay.insert(address, account);
    }

    /// The state root that committing this delta would produce, without
    /// actually writing anything.
    pub fn compute_root(&self) -> Result<Hash> {
        let committed = self.state.store.iter_all(CF_STATE)?;
        let mut merged: BTreeMap<Address, Vec<u8>> = BTreeMap::new();
        for (key, value) in committed {
            let address = address_from_key(&key);
            merged.insert(address, value);
        }
        for (address, account) in &self.overlay {
            merged.insert(
                *address,
                borsh::to_vec(account).expect("account encoding is infallible"),
            );
        }
        Ok(fold_root(
            merged.into_iter().map(|(a, v)| (a.0.to_vec(), v)),
        ))
    }

    /// Persist every overlaid account atomically and return the resulting
    /// state root.
    pub fn commit(self) -> Result<Hash> {
        let root = self.compute_root()?;
        let ops = self
            .overlay
            .into_iter()
            .map(|(address, account)| WriteOp::Put {
                cf: CF_STATE,
                key: address.0.to_vec(),
                value: borsh::to_vec(&account).expect("account encoding is infallible"),
            })
            .collect();
        self.state.store.write_batch(ops)?;
        Ok(root)
    }
}

fn address_from_key(key: &[u8]) -> Address {
    let bytes: [u8; 32] = key
        .try_into()
        .expect("state keys are always 32-byte addresses");
    Address(bytes)
}

/// Fold `(address_bytes, account_encoding)` pairs (already in address/key
/// order) into a single deterministic root hash.
fn fold_root(entries: impl Iterator<Item = (Vec<u8>, Vec<u8>)>) -> Hash {
    let mut acc = Hash::ZERO;
    for (key, value) in entries {
        let mut buf = Vec::with_capacity(32 + key.len() + value.len());
        buf.extend_from_slice(&acc.0);
        buf.extend_from_slice(&key);
        buf.extend_from_slice(&value);
        acc = Hash::digest(&buf);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_state() -> (tempfile::TempDir, State) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        (dir, State::new(store))
    }

    #[test]
    fn missing_account_is_empty() {
        let (_dir, state) = temp_state();
        let account = state.get_account(&Address([1u8; 32])).unwrap();
        assert_eq!(account, Account::empty());
    }

    #[test]
    fn delta_does_not_touch_storage_until_commit() {
        let (_dir, state) = temp_state();
        let addr = Address([2u8; 32]);
        let mut delta = state.begin_delta();
        delta.set_account(
            addr,
            Account {
                balance: 100,
                ..Account::empty()
            },
        );
        // Underlying state is untouched.
        assert_eq!(state.get_account(&addr).unwrap(), Account::empty());
        delta.commit().unwrap();
        assert_eq!(state.get_account(&addr).unwrap().balance, 100);
    }

    #[test]
    fn root_changes_deterministically_with_state() {
        let (_dir, state) = temp_state();
        let root_before = state.root().unwrap();

        let addr = Address([3u8; 32]);
        let mut delta = state.begin_delta();
        delta.set_account(
            addr,
            Account {
                balance: 50,
                ..Account::empty()
            },
        );
        let predicted_root = delta.compute_root().unwrap();
        let committed_root = delta.commit().unwrap();

        assert_eq!(predicted_root, committed_root);
        assert_ne!(root_before, committed_root);
        assert_eq!(state.root().unwrap(), committed_root);
    }

    #[test]
    fn root_is_independent_of_write_order() {
        let (dir_a, state_a) = temp_state();
        let (dir_b, state_b) = temp_state();
        let addr1 = Address([4u8; 32]);
        let addr2 = Address([5u8; 32]);

        let mut delta_a = state_a.begin_delta();
        delta_a.set_account(
            addr1,
            Account {
                balance: 1,
                ..Account::empty()
            },
        );
        delta_a.set_account(
            addr2,
            Account {
                balance: 2,
                ..Account::empty()
            },
        );
        delta_a.commit().unwrap();

        let mut delta_b = state_b.begin_delta();
        delta_b.set_account(
            addr2,
            Account {
                balance: 2,
                ..Account::empty()
            },
        );
        delta_b.set_account(
            addr1,
            Account {
                balance: 1,
                ..Account::empty()
            },
        );
        delta_b.commit().unwrap();

        assert_eq!(state_a.root().unwrap(), state_b.root().unwrap());
        drop(dir_a);
        drop(dir_b);
    }

    #[test]
    fn overlay_shadows_committed_value_before_commit() {
        let (_dir, state) = temp_state();
        let addr = Address([6u8; 32]);
        let mut delta = state.begin_delta();
        delta.set_account(
            addr,
            Account {
                balance: 10,
                ..Account::empty()
            },
        );
        delta.commit().unwrap();

        let mut delta2 = state.begin_delta();
        assert_eq!(delta2.get_account(&addr).unwrap().balance, 10);
        delta2.set_account(
            addr,
            Account {
                balance: 20,
                ..Account::empty()
            },
        );
        assert_eq!(delta2.get_account(&addr).unwrap().balance, 20);
        // Not committed yet: base state must still see the old value.
        assert_eq!(state.get_account(&addr).unwrap().balance, 10);
    }
}
