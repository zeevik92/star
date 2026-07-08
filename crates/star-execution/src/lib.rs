//! The state transition function: turns transactions into account-state
//! changes. M1 only executes `TxPayload::Transfer`; the other payload
//! variants (contracts, staking) are part of the wire format already but
//! are rejected here until their milestones land.

use star_crypto::verify;
use star_state::StateDelta;
use star_types::{Account, Event, Receipt, Transaction, TxPayload};
use thiserror::Error;

/// Flat gas cost for a transfer in v1 — there is no gas market yet, this is
/// just enough to exercise fee-deduction and receipt accounting end to end.
pub const TRANSFER_GAS: u64 = 21_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExecutionError {
    #[error("wrong chain id: expected {expected}, got {got}")]
    WrongChainId { expected: u64, got: u64 },
    #[error("transaction signature does not verify")]
    InvalidSignature,
    #[error("gas limit {limit} is too low for this transaction (needs {required})")]
    GasLimitTooLow { limit: u64, required: u64 },
    #[error("balance overflow")]
    Overflow,
    #[error("transaction payload not yet supported in this milestone")]
    UnsupportedPayload,
}

pub type Result<T> = std::result::Result<T, ExecutionError>;

/// Stateless checks: signature and chain id. Cheap enough to run before a
/// transaction is even admitted to the mempool.
pub fn check_tx(tx: &Transaction, chain_id: u64) -> Result<()> {
    if tx.chain_id != chain_id {
        return Err(ExecutionError::WrongChainId {
            expected: chain_id,
            got: tx.chain_id,
        });
    }
    verify(&tx.sender_public_key, &tx.signing_bytes(), &tx.signature)
        .map_err(|_| ExecutionError::InvalidSignature)?;
    Ok(())
}

/// Apply one transaction against `delta`, mutating account state and
/// returning a receipt.
///
/// - A bad nonce produces a failed receipt with **no** state change at
///   all: a correctly-behaving proposer/mempool should never include such
///   a transaction, so there is no "true" ordinal to charge against.
/// - Insufficient balance for the transfer amount still charges the gas
///   fee (and advances the nonce) if the sender can afford at least that
///   much, reverting only the value transfer — otherwise a sender could
///   spam unaffordable transfers for free. If the sender can't even
///   afford the fee, no state changes at all (same reasoning as bad nonce).
/// - Stateless failures (bad signature, wrong chain, insufficient gas
///   limit) are hard errors: such a transaction should never have been
///   included in a block in the first place.
pub fn apply_tx(delta: &mut StateDelta<'_>, tx: &Transaction, chain_id: u64) -> Result<Receipt> {
    check_tx(tx, chain_id)?;

    let tx_hash = tx.hash();
    let mut sender = delta
        .get_account(&tx.sender)
        .map_err(|_| ExecutionError::Overflow)?;

    if tx.nonce != sender.nonce {
        return Ok(fail_receipt(
            tx_hash,
            0,
            format!("bad nonce: expected {}, got {}", sender.nonce, tx.nonce),
        ));
    }

    let fee = (tx.gas_price)
        .checked_mul(TRANSFER_GAS as u128)
        .ok_or(ExecutionError::Overflow)?;

    match &tx.payload {
        TxPayload::Transfer { to, amount } => {
            if tx.gas_limit < TRANSFER_GAS {
                return Err(ExecutionError::GasLimitTooLow {
                    limit: tx.gas_limit,
                    required: TRANSFER_GAS,
                });
            }

            if sender.balance < fee {
                return Ok(fail_receipt(
                    tx_hash,
                    0,
                    "insufficient balance to cover gas fee".to_string(),
                ));
            }

            let total_debit = amount.checked_add(fee).ok_or(ExecutionError::Overflow)?;
            if sender.balance < total_debit {
                // Can't afford the transfer, but can afford the fee: charge
                // the fee and advance the nonce, but don't move any value.
                sender.balance = sender
                    .balance
                    .checked_sub(fee)
                    .ok_or(ExecutionError::Overflow)?;
                sender.nonce = sender
                    .nonce
                    .checked_add(1)
                    .ok_or(ExecutionError::Overflow)?;
                delta.set_account(tx.sender, sender);
                return Ok(fail_receipt(
                    tx_hash,
                    TRANSFER_GAS,
                    "insufficient balance for transfer amount".to_string(),
                ));
            }

            let mut recipient = delta
                .get_account(to)
                .map_err(|_| ExecutionError::Overflow)?;
            recipient.balance = recipient
                .balance
                .checked_add(*amount)
                .ok_or(ExecutionError::Overflow)?;

            sender.balance = sender
                .balance
                .checked_sub(total_debit)
                .ok_or(ExecutionError::Overflow)?;
            sender.nonce = sender
                .nonce
                .checked_add(1)
                .ok_or(ExecutionError::Overflow)?;

            delta.set_account(tx.sender, sender);
            delta.set_account(*to, recipient);

            Ok(Receipt {
                tx_hash,
                success: true,
                gas_used: TRANSFER_GAS,
                events: vec![Event {
                    topic: "transfer".to_string(),
                    data: transfer_event_data(&tx.sender, to, *amount),
                }],
                error: None,
            })
        }
        _ => Err(ExecutionError::UnsupportedPayload),
    }
}

fn transfer_event_data(
    from: &star_types::Address,
    to: &star_types::Address,
    amount: u128,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(32 + 32 + 16);
    data.extend_from_slice(&from.0);
    data.extend_from_slice(&to.0);
    data.extend_from_slice(&amount.to_be_bytes());
    data
}

fn fail_receipt(tx_hash: star_types::Hash, gas_used: u64, error: String) -> Receipt {
    Receipt {
        tx_hash,
        success: false,
        gas_used,
        events: vec![],
        error: Some(error),
    }
}

/// Apply a block's transactions in order, returning per-transaction
/// receipts. Aborts on the first stateless error (such a block should
/// never have been produced/accepted in the first place).
pub fn apply_block(
    delta: &mut StateDelta<'_>,
    transactions: &[Transaction],
    chain_id: u64,
) -> Result<Vec<Receipt>> {
    transactions
        .iter()
        .map(|tx| apply_tx(delta, tx, chain_id))
        .collect()
}

/// Fund an account directly, bypassing transaction execution. Used only for
/// genesis initialization.
pub fn genesis_mint(delta: &mut StateDelta<'_>, address: star_types::Address, balance: u128) {
    let mut account = delta
        .get_account(&address)
        .unwrap_or_else(|_| Account::empty());
    account.balance = balance;
    delta.set_account(address, account);
}

#[cfg(test)]
mod tests {
    use super::*;
    use star_crypto::KeyPair;
    use star_state::State;
    use star_storage::Store;
    use star_types::Signature;

    const CHAIN_ID: u64 = 1;

    fn temp_state() -> (tempfile::TempDir, State) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        (dir, State::new(store))
    }

    fn signed_transfer(
        sender: &KeyPair,
        nonce: u64,
        to: star_types::Address,
        amount: u128,
        gas_price: u128,
    ) -> Transaction {
        let mut tx = Transaction {
            chain_id: CHAIN_ID,
            sender: sender.address(),
            sender_public_key: sender.public_key(),
            nonce,
            gas_limit: TRANSFER_GAS,
            gas_price,
            payload: TxPayload::Transfer { to, amount },
            signature: Signature([0u8; 64]),
        };
        tx.signature = sender.sign(&tx.signing_bytes());
        tx
    }

    #[test]
    fn successful_transfer_moves_balance_and_increments_nonce() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), 1_000_000);

        let tx = signed_transfer(&alice, 0, bob.address(), 1_000, 1);
        let receipt = apply_tx(&mut delta, &tx, CHAIN_ID).unwrap();
        assert!(receipt.success);

        assert_eq!(delta.get_account(&bob.address()).unwrap().balance, 1_000);
        let alice_account = delta.get_account(&alice.address()).unwrap();
        assert_eq!(
            alice_account.balance,
            1_000_000 - 1_000 - TRANSFER_GAS as u128
        );
        assert_eq!(alice_account.nonce, 1);
    }

    #[test]
    fn invalid_signature_is_a_hard_error() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();
        let mut tx = signed_transfer(&alice, 0, bob.address(), 100, 1);
        tx.signature = Signature([0xffu8; 64]);

        let mut delta = state.begin_delta();
        let result = apply_tx(&mut delta, &tx, CHAIN_ID);
        assert_eq!(result, Err(ExecutionError::InvalidSignature));
    }

    #[test]
    fn wrong_chain_id_is_a_hard_error() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();
        let tx = signed_transfer(&alice, 0, bob.address(), 100, 1);

        let mut delta = state.begin_delta();
        let result = apply_tx(&mut delta, &tx, CHAIN_ID + 1);
        assert_eq!(
            result,
            Err(ExecutionError::WrongChainId {
                expected: CHAIN_ID + 1,
                got: CHAIN_ID
            })
        );
    }

    #[test]
    fn bad_nonce_produces_failed_receipt_not_error() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), 1_000_000);

        let tx = signed_transfer(&alice, 5, bob.address(), 100, 1);
        let receipt = apply_tx(&mut delta, &tx, CHAIN_ID).unwrap();
        assert!(!receipt.success);
        assert!(receipt.error.unwrap().contains("bad nonce"));
        // Nonce/balance must be untouched on a stateful failure.
        assert_eq!(delta.get_account(&alice.address()).unwrap().nonce, 0);
    }

    #[test]
    fn insufficient_balance_for_fee_produces_failed_receipt_with_no_state_change() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), 10);

        let tx = signed_transfer(&alice, 0, bob.address(), 1_000_000, 1);
        let receipt = apply_tx(&mut delta, &tx, CHAIN_ID).unwrap();
        assert!(!receipt.success);
        assert_eq!(receipt.gas_used, 0);
        assert_eq!(delta.get_account(&bob.address()).unwrap().balance, 0);
        let alice_account = delta.get_account(&alice.address()).unwrap();
        assert_eq!(alice_account.balance, 10);
        assert_eq!(alice_account.nonce, 0);
    }

    #[test]
    fn insufficient_balance_for_amount_still_charges_fee_and_advances_nonce() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), TRANSFER_GAS as u128 + 5);

        let tx = signed_transfer(&alice, 0, bob.address(), 1_000_000, 1);
        let receipt = apply_tx(&mut delta, &tx, CHAIN_ID).unwrap();
        assert!(!receipt.success);
        assert_eq!(receipt.gas_used, TRANSFER_GAS);
        assert_eq!(delta.get_account(&bob.address()).unwrap().balance, 0);
        let alice_account = delta.get_account(&alice.address()).unwrap();
        assert_eq!(alice_account.balance, 5);
        assert_eq!(alice_account.nonce, 1);
    }

    #[test]
    fn replay_of_same_tx_fails_second_time_on_nonce() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), 1_000_000);

        let tx = signed_transfer(&alice, 0, bob.address(), 100, 1);
        let first = apply_tx(&mut delta, &tx, CHAIN_ID).unwrap();
        assert!(first.success);
        let second = apply_tx(&mut delta, &tx, CHAIN_ID).unwrap();
        assert!(!second.success);
    }

    #[test]
    fn apply_block_applies_transactions_in_order() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();
        let bob = KeyPair::generate();
        let carol = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), 1_000_000);

        let tx1 = signed_transfer(&alice, 0, bob.address(), 100, 1);
        let tx2 = signed_transfer(&alice, 1, carol.address(), 50, 1);

        let receipts = apply_block(&mut delta, &[tx1, tx2], CHAIN_ID).unwrap();
        assert!(receipts.iter().all(|r| r.success));
        assert_eq!(delta.get_account(&bob.address()).unwrap().balance, 100);
        assert_eq!(delta.get_account(&carol.address()).unwrap().balance, 50);
    }

    #[test]
    fn unsupported_payload_is_rejected() {
        let (_dir, state) = temp_state();
        let alice = KeyPair::generate();

        let mut delta = state.begin_delta();
        genesis_mint(&mut delta, alice.address(), 1_000_000);

        let mut tx = Transaction {
            chain_id: CHAIN_ID,
            sender: alice.address(),
            sender_public_key: alice.public_key(),
            nonce: 0,
            gas_limit: TRANSFER_GAS,
            gas_price: 1,
            payload: TxPayload::Bond { amount: 100 },
            signature: Signature([0u8; 64]),
        };
        tx.signature = alice.sign(&tx.signing_bytes());

        let result = apply_tx(&mut delta, &tx, CHAIN_ID);
        assert_eq!(result, Err(ExecutionError::UnsupportedPayload));
    }
}
