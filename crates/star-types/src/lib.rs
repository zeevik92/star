//! Core primitives shared across the `star` blockchain: hashes, addresses,
//! blocks, transactions and accounts. This crate has no I/O and no consensus
//! or storage logic — it only defines the canonical (Borsh-encoded) wire and
//! hashing format that every other crate builds on.

use borsh::{BorshDeserialize, BorshSerialize};
use std::fmt;

/// A 32-byte BLAKE3 digest.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, BorshSerialize, BorshDeserialize,
)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub const ZERO: Hash = Hash([0u8; 32]);

    pub fn digest(bytes: &[u8]) -> Hash {
        Hash(*blake3::hash(bytes).as_bytes())
    }

    /// Hash the canonical Borsh encoding of a value.
    pub fn of<T: BorshSerialize>(value: &T) -> Hash {
        let bytes = borsh::to_vec(value).expect("borsh serialization is infallible for star types");
        Hash::digest(&bytes)
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// A 32-byte account address, derived as `blake3(public_key)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, BorshSerialize, BorshDeserialize)]
pub struct Address(pub [u8; 32]);

impl Address {
    pub fn from_public_key(pk: &PublicKey) -> Address {
        Address(*blake3::hash(&pk.0).as_bytes())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// An ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, BorshSerialize, BorshDeserialize)]
pub struct PublicKey(pub [u8; 32]);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// An ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Signature(pub [u8; 64]);

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// The body of a transaction: what it actually does.
///
/// Only `Transfer` is executed as of milestone M1; the remaining variants
/// are part of the stable wire format so later milestones (contracts,
/// staking) don't need a breaking transaction-format change.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum TxPayload {
    Transfer {
        to: Address,
        amount: u128,
    },
    DeployContract {
        code: Vec<u8>,
        init_args: Vec<u8>,
    },
    CallContract {
        contract: Address,
        method: String,
        args: Vec<u8>,
    },
    Bond {
        amount: u128,
    },
    Unbond {
        amount: u128,
    },
}

/// A signed transaction.
///
/// `chain_id` + `sender` + `nonce` together provide replay protection across
/// chains and across re-submission of the same transaction.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Transaction {
    pub chain_id: u64,
    pub sender: Address,
    pub sender_public_key: PublicKey,
    pub nonce: u64,
    pub gas_limit: u64,
    pub gas_price: u128,
    pub payload: TxPayload,
    pub signature: Signature,
}

impl Transaction {
    /// The bytes that are actually signed: everything except the signature
    /// itself. Encoded once via a dedicated struct so the signing payload
    /// can never accidentally drift from the field order above.
    pub fn signing_bytes(&self) -> Vec<u8> {
        #[derive(BorshSerialize)]
        struct SigningPayload<'a> {
            chain_id: u64,
            sender: Address,
            sender_public_key: PublicKey,
            nonce: u64,
            gas_limit: u64,
            gas_price: u128,
            payload: &'a TxPayload,
        }
        let payload = SigningPayload {
            chain_id: self.chain_id,
            sender: self.sender,
            sender_public_key: self.sender_public_key,
            nonce: self.nonce,
            gas_limit: self.gas_limit,
            gas_price: self.gas_price,
            payload: &self.payload,
        };
        borsh::to_vec(&payload).expect("borsh serialization is infallible for star types")
    }

    pub fn hash(&self) -> Hash {
        Hash::of(self)
    }
}

/// An account: balance, replay-protection nonce, and (optionally) attached
/// contract code + storage root.
#[derive(Clone, Debug, PartialEq, Eq, Default, BorshSerialize, BorshDeserialize)]
pub struct Account {
    pub nonce: u64,
    pub balance: u128,
    pub code_hash: Option<Hash>,
    pub storage_root: Hash,
}

impl Account {
    pub fn empty() -> Account {
        Account {
            nonce: 0,
            balance: 0,
            code_hash: None,
            storage_root: Hash::ZERO,
        }
    }
}

/// An event emitted during transaction execution (transfers, contract calls).
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Event {
    pub topic: String,
    pub data: Vec<u8>,
}

/// The result of applying one transaction.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Receipt {
    pub tx_hash: Hash,
    pub success: bool,
    pub gas_used: u64,
    pub events: Vec<Event>,
    pub error: Option<String>,
}

/// A block header. Every consensus-relevant root (state, tx, receipts,
/// validator set, previous commit) lives here so the header alone is enough
/// to verify a block's contents against.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct BlockHeader {
    pub height: u64,
    pub parent_hash: Hash,
    pub timestamp_ms: u64,
    pub proposer: Address,
    pub tx_root: Hash,
    pub state_root: Hash,
    pub receipts_root: Hash,
    pub validators_hash: Hash,
    pub last_commit_hash: Hash,
    pub app_version: u32,
}

impl BlockHeader {
    pub fn hash(&self) -> Hash {
        Hash::of(self)
    }
}

/// A full block: header plus the ordered transaction list.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    pub fn hash(&self) -> Hash {
        self.header.hash()
    }

    /// Merkle-ish root over the transaction list. M1 uses a simple ordered
    /// hash chain (sufficient for integrity + determinism); a proper Merkle
    /// tree with inclusion proofs lands with the state trie work.
    pub fn compute_tx_root(transactions: &[Transaction]) -> Hash {
        hash_list(transactions.iter().map(Transaction::hash))
    }
}

/// Combine a list of hashes into a single deterministic root by folding
/// them left-to-right through BLAKE3. Order-sensitive by design (tx order
/// within a block is consensus-critical).
pub fn hash_list(items: impl IntoIterator<Item = Hash>) -> Hash {
    let mut acc = Hash::ZERO;
    for item in items {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(&acc.0);
        buf.extend_from_slice(&item.0);
        acc = Hash::digest(&buf);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tx() -> Transaction {
        Transaction {
            chain_id: 1,
            sender: Address([1u8; 32]),
            sender_public_key: PublicKey([2u8; 32]),
            nonce: 0,
            gas_limit: 21_000,
            gas_price: 1,
            payload: TxPayload::Transfer {
                to: Address([3u8; 32]),
                amount: 100,
            },
            signature: Signature([4u8; 64]),
        }
    }

    #[test]
    fn transaction_round_trips_through_borsh() {
        let tx = sample_tx();
        let bytes = borsh::to_vec(&tx).unwrap();
        let decoded: Transaction = borsh::from_slice(&bytes).unwrap();
        assert_eq!(tx, decoded);
    }

    #[test]
    fn signing_bytes_exclude_signature() {
        let mut tx = sample_tx();
        let signing_bytes_before = tx.signing_bytes();
        tx.signature = Signature([9u8; 64]);
        let signing_bytes_after = tx.signing_bytes();
        assert_eq!(signing_bytes_before, signing_bytes_after);
    }

    #[test]
    fn tx_hash_changes_with_content() {
        let tx_a = sample_tx();
        let mut tx_b = sample_tx();
        tx_b.nonce = 1;
        assert_ne!(tx_a.hash().0, tx_b.hash().0);
    }

    #[test]
    fn block_header_round_trips_through_borsh() {
        let header = BlockHeader {
            height: 1,
            parent_hash: Hash::ZERO,
            timestamp_ms: 0,
            proposer: Address([0u8; 32]),
            tx_root: Hash::ZERO,
            state_root: Hash::ZERO,
            receipts_root: Hash::ZERO,
            validators_hash: Hash::ZERO,
            last_commit_hash: Hash::ZERO,
            app_version: 1,
        };
        let bytes = borsh::to_vec(&header).unwrap();
        let decoded: BlockHeader = borsh::from_slice(&bytes).unwrap();
        assert_eq!(header, decoded);
    }

    #[test]
    fn hash_list_is_order_sensitive() {
        let a = Hash::digest(b"a");
        let b = Hash::digest(b"b");
        assert_ne!(hash_list([a, b]).0, hash_list([b, a]).0);
    }

    #[test]
    fn account_default_is_empty() {
        let acc = Account::empty();
        assert_eq!(acc.balance, 0);
        assert_eq!(acc.nonce, 0);
        assert_eq!(acc.code_hash, None);
    }
}
