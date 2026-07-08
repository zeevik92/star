//! RocksDB-backed key/value storage with a small set of column families.
//! This crate is deliberately dumb: it knows nothing about blocks, state
//! trie shape, or consensus — it just persists bytes under column families,
//! atomically via `WriteBatch`. Everything domain-specific lives in
//! `star-state` / `star-execution`, which are the only expected callers.

use rocksdb::{ColumnFamilyDescriptor, Options, DB};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

pub const CF_BLOCKS: &str = "blocks";
pub const CF_STATE: &str = "state";
pub const CF_META: &str = "meta";

const COLUMN_FAMILIES: &[&str] = &[CF_BLOCKS, CF_STATE, CF_META];

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("rocksdb error: {0}")]
    RocksDb(#[from] rocksdb::Error),
    #[error("unknown column family: {0}")]
    UnknownColumnFamily(String),
}

pub type Result<T> = std::result::Result<T, StorageError>;

/// A single write, batched atomically with others via [`Store::write_batch`].
pub enum WriteOp {
    Put {
        cf: &'static str,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        cf: &'static str,
        key: Vec<u8>,
    },
}

#[derive(Clone)]
pub struct Store {
    db: Arc<DB>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Store> {
        let mut db_opts = Options::default();
        db_opts.create_if_missing(true);
        db_opts.create_missing_column_families(true);

        let cf_descriptors: Vec<ColumnFamilyDescriptor> = COLUMN_FAMILIES
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(*name, Options::default()))
            .collect();

        let db = DB::open_cf_descriptors(&db_opts, path, cf_descriptors)?;
        Ok(Store { db: Arc::new(db) })
    }

    fn cf_handle(&self, cf: &str) -> Result<&rocksdb::ColumnFamily> {
        self.db
            .cf_handle(cf)
            .ok_or_else(|| StorageError::UnknownColumnFamily(cf.to_string()))
    }

    pub fn get(&self, cf: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let handle = self.cf_handle(cf)?;
        Ok(self.db.get_cf(handle, key)?)
    }

    pub fn put(&self, cf: &str, key: &[u8], value: &[u8]) -> Result<()> {
        let handle = self.cf_handle(cf)?;
        self.db.put_cf(handle, key, value)?;
        Ok(())
    }

    pub fn delete(&self, cf: &str, key: &[u8]) -> Result<()> {
        let handle = self.cf_handle(cf)?;
        self.db.delete_cf(handle, key)?;
        Ok(())
    }

    /// Read every key/value pair in a column family, in RocksDB's
    /// lexicographic key order. Used to compute a deterministic state root
    /// over the full account set; fine at devnet scale, would need a real
    /// incremental Merkle structure to stay cheap at production scale.
    pub fn iter_all(&self, cf: &str) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let handle = self.cf_handle(cf)?;
        let mut out = Vec::new();
        for item in self.db.iterator_cf(handle, rocksdb::IteratorMode::Start) {
            let (key, value) = item?;
            out.push((key.to_vec(), value.to_vec()));
        }
        Ok(out)
    }

    /// Apply a set of writes atomically: either all of them land, or none do.
    /// Used when committing a block, so a crash mid-commit can never leave
    /// state and block storage inconsistent with each other.
    pub fn write_batch(&self, ops: Vec<WriteOp>) -> Result<()> {
        let mut batch = rocksdb::WriteBatch::default();
        for op in ops {
            match op {
                WriteOp::Put { cf, key, value } => {
                    let handle = self.cf_handle(cf)?;
                    batch.put_cf(handle, key, value);
                }
                WriteOp::Delete { cf, key } => {
                    let handle = self.cf_handle(cf)?;
                    batch.delete_cf(handle, key);
                }
            }
        }
        self.db.write(batch)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        (dir, store)
    }

    #[test]
    fn put_then_get_round_trips() {
        let (_dir, store) = temp_store();
        store.put(CF_META, b"key", b"value").unwrap();
        assert_eq!(store.get(CF_META, b"key").unwrap(), Some(b"value".to_vec()));
    }

    #[test]
    fn get_missing_key_returns_none() {
        let (_dir, store) = temp_store();
        assert_eq!(store.get(CF_META, b"missing").unwrap(), None);
    }

    #[test]
    fn delete_removes_key() {
        let (_dir, store) = temp_store();
        store.put(CF_STATE, b"k", b"v").unwrap();
        store.delete(CF_STATE, b"k").unwrap();
        assert_eq!(store.get(CF_STATE, b"k").unwrap(), None);
    }

    #[test]
    fn write_batch_is_all_or_nothing_in_effect() {
        let (_dir, store) = temp_store();
        store
            .write_batch(vec![
                WriteOp::Put {
                    cf: CF_BLOCKS,
                    key: b"a".to_vec(),
                    value: b"1".to_vec(),
                },
                WriteOp::Put {
                    cf: CF_STATE,
                    key: b"b".to_vec(),
                    value: b"2".to_vec(),
                },
            ])
            .unwrap();
        assert_eq!(store.get(CF_BLOCKS, b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get(CF_STATE, b"b").unwrap(), Some(b"2".to_vec()));
    }

    #[test]
    fn unknown_column_family_errors() {
        let (_dir, store) = temp_store();
        assert!(matches!(
            store.get("nonexistent", b"k"),
            Err(StorageError::UnknownColumnFamily(_))
        ));
    }

    #[test]
    fn iter_all_returns_entries_in_key_order() {
        let (_dir, store) = temp_store();
        store.put(CF_STATE, b"b", b"2").unwrap();
        store.put(CF_STATE, b"a", b"1").unwrap();
        let entries = store.iter_all(CF_STATE).unwrap();
        assert_eq!(
            entries,
            vec![
                (b"a".to_vec(), b"1".to_vec()),
                (b"b".to_vec(), b"2".to_vec())
            ]
        );
    }

    #[test]
    fn reopening_store_persists_data() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = Store::open(dir.path()).unwrap();
            store.put(CF_META, b"persisted", b"yes").unwrap();
        }
        let store = Store::open(dir.path()).unwrap();
        assert_eq!(
            store.get(CF_META, b"persisted").unwrap(),
            Some(b"yes".to_vec())
        );
    }
}
