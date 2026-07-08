mod chain;
mod keystore;

use anyhow::{bail, Result};
use chain::Chain;
use clap::{Parser, Subcommand};
use star_types::{Address, Signature, Transaction, TxPayload};
use std::path::{Path, PathBuf};

/// `star-node`: a single-validator devnet node for milestone M1.
///
/// There is no networking or RPC yet (that's M2/M3) — every subcommand
/// opens the on-disk chain state, performs one action, and exits, so the
/// same data directory can be driven from repeated short-lived invocations
/// (`init`, `transfer`, `status`, ...) the way a demo script would.
#[derive(Parser)]
#[command(name = "star-node", version)]
struct Cli {
    /// Directory holding this node's keys and chain database.
    #[arg(long, global = true, default_value = "./star-devnet")]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new chain: generates the validator key (and any allocation
    /// recipient keys that don't already exist) and commits the genesis
    /// block.
    Init {
        #[arg(long, default_value_t = 1)]
        chain_id: u64,
        /// Label for this node's validator/proposer key.
        #[arg(long, default_value = "validator")]
        validator: String,
        /// Initial balance grants, formatted `label=amount`. May be
        /// repeated. The validator itself is not funded unless listed here.
        #[arg(long = "alloc", value_parser = parse_alloc)]
        allocations: Vec<(String, u128)>,
    },
    /// Generate a new named keypair under `<data_dir>/keys/<name>.json`.
    Keygen {
        #[arg(long)]
        name: String,
    },
    /// Submit a transfer: builds, signs, and immediately finalizes a new
    /// block containing exactly this one transaction (the SoloConsensus
    /// stub has no mempool or batching yet).
    Transfer {
        #[arg(long)]
        from: String,
        /// Recipient: either a key label known to this node, or a hex address.
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u128,
        #[arg(long, default_value_t = 1)]
        gas_price: u128,
    },
    /// Print the latest chain height, hash and state root.
    Status,
    /// Print an account's balance and nonce.
    Balance {
        /// Either a key label known to this node, or a hex address.
        account: String,
    },
    /// Print a block by height.
    Block { height: u64 },
}

fn parse_alloc(s: &str) -> Result<(String, u128), String> {
    let (label, amount) = s
        .split_once('=')
        .ok_or_else(|| format!("expected label=amount, got '{s}'"))?;
    let amount: u128 = amount
        .parse()
        .map_err(|_| format!("invalid amount '{amount}'"))?;
    Ok((label.to_string(), amount))
}

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.data_dir)?;

    match cli.command {
        Command::Init {
            chain_id,
            validator,
            allocations,
        } => cmd_init(&cli.data_dir, chain_id, &validator, &allocations),
        Command::Keygen { name } => cmd_keygen(&cli.data_dir, &name),
        Command::Transfer {
            from,
            to,
            amount,
            gas_price,
        } => cmd_transfer(&cli.data_dir, &from, &to, amount, gas_price),
        Command::Status => cmd_status(&cli.data_dir),
        Command::Balance { account } => cmd_balance(&cli.data_dir, &account),
        Command::Block { height } => cmd_block(&cli.data_dir, height),
    }
}

fn cmd_init(
    data_dir: &Path,
    chain_id: u64,
    validator: &str,
    allocations: &[(String, u128)],
) -> Result<()> {
    let validator_key = keystore::load_or_generate(data_dir, validator)?;

    let mut resolved_allocations = Vec::with_capacity(allocations.len());
    for (label, amount) in allocations {
        let key = keystore::load_or_generate(data_dir, label)?;
        resolved_allocations.push((key.address(), *amount));
    }

    let chain = Chain::open(data_dir)?;
    let genesis = chain.init_genesis(chain_id, validator_key.address(), &resolved_allocations)?;

    println!("Chain initialized (chain_id={chain_id})");
    println!("  validator: {} ({})", validator, validator_key.address());
    println!("  genesis block hash: {}", genesis.hash());
    println!("  genesis state root: {}", genesis.header.state_root);
    for (label, amount) in allocations {
        println!("  funded {label}: {amount}");
    }
    Ok(())
}

fn cmd_keygen(data_dir: &Path, name: &str) -> Result<()> {
    let key = keystore::generate(data_dir, name)?;
    println!("{name}: {}", key.address());
    Ok(())
}

fn cmd_transfer(
    data_dir: &Path,
    from: &str,
    to: &str,
    amount: u128,
    gas_price: u128,
) -> Result<()> {
    let chain = Chain::open(data_dir)?;
    if !chain.is_initialized()? {
        bail!("chain not initialized: run `star-node init` first");
    }

    let sender_key = keystore::load(data_dir, from)?;
    let recipient = resolve_address(data_dir, to)?;
    let sender_account = chain.get_account(&sender_key.address())?;

    let mut tx = Transaction {
        chain_id: chain.chain_id()?,
        sender: sender_key.address(),
        sender_public_key: sender_key.public_key(),
        nonce: sender_account.nonce,
        gas_limit: star_execution::TRANSFER_GAS,
        gas_price,
        payload: TxPayload::Transfer {
            to: recipient,
            amount,
        },
        signature: Signature([0u8; 64]),
    };
    tx.signature = sender_key.sign(&tx.signing_bytes());

    let proposer = chain.validator_address()?;
    let (block, receipts) = chain.produce_block(proposer, vec![tx])?;

    let receipt = &receipts[0];
    if receipt.success {
        println!("Transfer succeeded in block {}", block.header.height);
    } else {
        println!(
            "Transfer FAILED in block {}: {}",
            block.header.height,
            receipt.error.as_deref().unwrap_or("unknown error")
        );
    }
    println!("  block hash:  {}", block.hash());
    println!("  state root:  {}", block.header.state_root);
    println!("  gas used:    {}", receipt.gas_used);
    Ok(())
}

fn cmd_status(data_dir: &Path) -> Result<()> {
    let chain = Chain::open(data_dir)?;
    if !chain.is_initialized()? {
        println!("chain not initialized");
        return Ok(());
    }
    let height = chain.latest_height()?;
    let hash = chain.latest_hash()?;
    let block = chain.get_block(height)?.expect("latest block must exist");
    println!("chain_id:    {}", chain.chain_id()?);
    println!("height:      {height}");
    println!("latest hash: {hash}");
    println!("state root:  {}", block.header.state_root);
    Ok(())
}

fn cmd_balance(data_dir: &Path, account: &str) -> Result<()> {
    let chain = Chain::open(data_dir)?;
    let address = resolve_address(data_dir, account)?;
    let acc = chain.get_account(&address)?;
    println!("address: {address}");
    println!("balance: {}", acc.balance);
    println!("nonce:   {}", acc.nonce);
    Ok(())
}

fn cmd_block(data_dir: &Path, height: u64) -> Result<()> {
    let chain = Chain::open(data_dir)?;
    match chain.get_block(height)? {
        Some(block) => {
            println!("height:       {}", block.header.height);
            println!("hash:         {}", block.hash());
            println!("parent_hash:  {}", block.header.parent_hash);
            println!("proposer:     {}", block.header.proposer);
            println!("state_root:   {}", block.header.state_root);
            println!("tx_count:     {}", block.transactions.len());
        }
        None => println!("no block at height {height}"),
    }
    Ok(())
}

/// Resolve a CLI-supplied account reference: a 64-character hex string is
/// treated as a raw address, anything else is looked up as a key label.
fn resolve_address(data_dir: &Path, reference: &str) -> Result<Address> {
    if reference.len() == 64 {
        if let Ok(bytes) = hex::decode(reference) {
            if let Ok(array) = <[u8; 32]>::try_from(bytes.as_slice()) {
                return Ok(Address(array));
            }
        }
    }
    Ok(keystore::load(data_dir, reference)?.address())
}
