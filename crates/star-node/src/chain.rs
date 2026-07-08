//! Wires `star-storage` + `star-state` + `star-execution` together behind a
//! tiny "SoloConsensus" stub: this node is the only validator, so it can
//! propose and immediately finalize a block with no voting round at all.
//! It exists purely to prove the storage/state/execution pipeline end to
//! end; the real BFT round-based engine (`star-consensus`) replaces this
//! in milestone M2, at which point block production requires `+2/3` of
//! voting power to agree before anything commits.

use anyhow::{bail, Result};
use star_execution::{apply_block, genesis_mint};
use star_state::State;
use star_storage::{Store, CF_BLOCKS, CF_META};
use star_types::{Address, Block, BlockHeader, Hash, Transaction};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const META_KEY_LATEST_HEIGHT: &[u8] = b"latest_height";
const META_KEY_LATEST_HASH: &[u8] = b"latest_hash";
const META_KEY_CHAIN_ID: &[u8] = b"chain_id";
const META_KEY_VALIDATOR: &[u8] = b"validator_address";

const APP_VERSION: u32 = 1;

pub struct Chain {
    store: Store,
    state: State,
}

impl Chain {
    pub fn open(data_dir: &Path) -> Result<Chain> {
        let store = Store::open(data_dir.join("db"))?;
        let state = State::new(store.clone());
        Ok(Chain { store, state })
    }

    pub fn is_initialized(&self) -> Result<bool> {
        Ok(self.store.get(CF_META, META_KEY_LATEST_HEIGHT)?.is_some())
    }

    pub fn chain_id(&self) -> Result<u64> {
        let bytes = self
            .store
            .get(CF_META, META_KEY_CHAIN_ID)?
            .ok_or_else(|| anyhow::anyhow!("chain not initialized"))?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    pub fn latest_height(&self) -> Result<u64> {
        match self.store.get(CF_META, META_KEY_LATEST_HEIGHT)? {
            Some(bytes) => Ok(u64::from_le_bytes(bytes.try_into().unwrap())),
            None => bail!("chain not initialized: run `star-node init` first"),
        }
    }

    pub fn latest_hash(&self) -> Result<Hash> {
        match self.store.get(CF_META, META_KEY_LATEST_HASH)? {
            Some(bytes) => Ok(Hash(bytes.try_into().unwrap())),
            None => bail!("chain not initialized: run `star-node init` first"),
        }
    }

    pub fn get_block(&self, height: u64) -> Result<Option<Block>> {
        match self.store.get(CF_BLOCKS, &height.to_be_bytes())? {
            Some(bytes) => Ok(Some(borsh::from_slice(&bytes)?)),
            None => Ok(None),
        }
    }

    pub fn get_account(&self, address: &Address) -> Result<star_types::Account> {
        Ok(self.state.get_account(address)?)
    }

    /// This solo validator's address, fixed at genesis. Blocks aren't
    /// signed by the proposer yet (that lands with real BFT voting in M2),
    /// so producing a block only needs this address, not the validator's
    /// private key.
    pub fn validator_address(&self) -> Result<Address> {
        let bytes = self
            .store
            .get(CF_META, META_KEY_VALIDATOR)?
            .ok_or_else(|| anyhow::anyhow!("chain not initialized"))?;
        Ok(Address(bytes.try_into().unwrap()))
    }

    /// Create the genesis block (height 0): mints the initial allocations
    /// and persists chain metadata. Fails if the chain already has a
    /// genesis block, since re-running genesis would silently fork history.
    pub fn init_genesis(
        &self,
        chain_id: u64,
        proposer: Address,
        allocations: &[(Address, u128)],
    ) -> Result<Block> {
        if self.is_initialized()? {
            bail!("chain already initialized");
        }

        let mut delta = self.state.begin_delta();
        for (address, balance) in allocations {
            genesis_mint(&mut delta, *address, *balance);
        }
        let state_root = delta.commit()?;

        let header = BlockHeader {
            height: 0,
            parent_hash: Hash::ZERO,
            timestamp_ms: now_ms(),
            proposer,
            tx_root: Block::compute_tx_root(&[]),
            state_root,
            receipts_root: star_types::hash_list([]),
            validators_hash: Hash::digest(&proposer.0),
            last_commit_hash: Hash::ZERO,
            app_version: APP_VERSION,
        };
        let block = Block {
            header,
            transactions: vec![],
        };
        self.persist_block(&block)?;

        self.store
            .put(CF_META, META_KEY_CHAIN_ID, &chain_id.to_le_bytes())?;
        self.store.put(CF_META, META_KEY_VALIDATOR, &proposer.0)?;
        Ok(block)
    }

    /// Propose-and-immediately-finalize one block containing `transactions`,
    /// as this solo validator. Returns the new block and its receipts.
    pub fn produce_block(
        &self,
        proposer: Address,
        transactions: Vec<Transaction>,
    ) -> Result<(Block, Vec<star_types::Receipt>)> {
        let chain_id = self.chain_id()?;
        let parent_height = self.latest_height()?;
        let parent_hash = self.latest_hash()?;

        let mut delta = self.state.begin_delta();
        let receipts = apply_block(&mut delta, &transactions, chain_id)?;
        let state_root = delta.commit()?;

        let header = BlockHeader {
            height: parent_height + 1,
            parent_hash,
            timestamp_ms: now_ms(),
            proposer,
            tx_root: Block::compute_tx_root(&transactions),
            state_root,
            receipts_root: star_types::hash_list(receipts.iter().map(Hash::of)),
            validators_hash: Hash::digest(&proposer.0),
            last_commit_hash: Hash::ZERO,
            app_version: APP_VERSION,
        };
        let block = Block {
            header,
            transactions,
        };
        self.persist_block(&block)?;
        Ok((block, receipts))
    }

    fn persist_block(&self, block: &Block) -> Result<()> {
        let bytes = borsh::to_vec(block)?;
        self.store
            .put(CF_BLOCKS, &block.header.height.to_be_bytes(), &bytes)?;
        self.store.put(
            CF_META,
            META_KEY_LATEST_HEIGHT,
            &block.header.height.to_le_bytes(),
        )?;
        self.store
            .put(CF_META, META_KEY_LATEST_HASH, &block.hash().0)?;
        Ok(())
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
