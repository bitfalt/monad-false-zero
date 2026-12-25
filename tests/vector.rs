//! Checks on `vector.json` with unmodified `alloy-trie` 0.9.9. No snapshot data
//! is needed: `cargo test` runs from a fresh clone.
use alloy_primitives::{B256, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use false_zero::{Vector, verify_mpt_proof};

fn vector() -> Vector {
    Vector::load(&format!("{}/vector.json", env!("CARGO_MANIFEST_DIR"))).expect("vector.json")
}

/// The USDC account that the block's state root commits to, with its storage
/// root. Without this, the storage proofs below would prove nothing.
#[test]
fn usdc_account_is_in_the_state_trie() {
    let v = vector();
    verify_proof(
        v.state_root,
        Nibbles::unpack(keccak256(v.usdc)),
        Some(v.account_value.to_vec()),
        &v.account_proof,
    )
    .expect("account proof");
    assert!(
        v.account_value.windows(32).any(|w| w == v.storage_root),
        "the leaf carries the storage root"
    );
    println!("block {} state root {}", v.block_number, v.state_root);
    println!("USDC storage root {}", v.storage_root);
    println!("USDC account leaf: {}", false_zero::hex(&v.account_value));
    println!("account proof: {} nodes, Ok", v.account_proof.len());
}

/// The finding: an unmodified Ethereum verifier reads the holder's slot as zero.
#[test]
fn ethereum_verifier_accepts_a_false_zero() {
    let v = vector();
    // An Ethereum verifier holds the proof of absence and asks for the value.
    let value = verify_mpt_proof(v.storage_root, v.slot, None, &v.false_zero.proof)
        .expect("proof of absence");
    assert_eq!(value, None, "an absent leaf is zero");
    // The slot in the response, and the key the verifier hashes it into.
    assert_eq!(v.false_zero.key, v.slot);
    assert_ne!(
        v.page_key,
        keccak256(v.slot),
        "the Monad page key is not keccak256(slot)"
    );
    println!("slot {}", v.slot);
    println!(
        "ethereum verifier result: {value:?} = 0, true balance: {} ({})",
        v.true_balance,
        v.true_balance as f64 / 1e6
    );
    println!("proof nodes: {}", v.false_zero.proof.len());
}

/// The same proof fails against another root, so the false zero comes from the
/// Monad layout, not from a weak proof.
#[test]
fn same_proof_fails_against_another_root() {
    let v = vector();
    let mut other = v.storage_root;
    other.0[0] ^= 1;
    let err = verify_mpt_proof(other, v.slot, None, &v.false_zero.proof).expect_err("wrong root");
    println!("against another root: {err}");
}

/// The honest Monad proof is right under `keccak256(slot >> 7)`.
#[test]
fn honest_proof_holds_under_the_monad_key() {
    let v = vector();
    assert_eq!(v.honest.key, v.page_key);
    verify_proof(
        v.storage_root,
        Nibbles::unpack(v.page_key),
        Some(v.honest.value.to_vec()),
        &v.honest.proof,
    )
    .expect("honest proof");
    println!(
        "honest proof under keccak256(slot >> 7): Ok, value {}",
        false_zero::hex(&v.honest.value)
    );
}

/// For this balance, the honest Monad proof is an error for an Ethereum verifier.
/// This is not true for every contract: see `tests/honest_zero.rs`.
#[test]
fn ethereum_verifier_rejects_the_honest_monad_proof() {
    let v = vector();
    let err =
        verify_mpt_proof(v.storage_root, v.slot, None, &v.honest.proof).expect_err("honest proof");
    let text = err.to_string();
    assert!(
        text.contains("mismatch") || text.contains("invalid"),
        "{text}"
    );
    println!("ethereum verifier on the honest proof: {text}");
}

/// Slot 0 of a page: `keccak256(0)` is both the Ethereum key of slot 0 and the
/// Monad key of page 0. There the verifier reads the page commitment as the
/// value of slot 0: a wrong value, not a zero.
#[test]
fn slot_zero_reads_the_page_commitment() {
    let v = vector();
    let Some(zero) = &v.slot_zero else {
        println!("no slot 0 in this contract");
        return;
    };
    verify_mpt_proof(v.storage_root, zero.key, Some(&zero.value), &zero.proof)
        .expect("slot 0 proof");
    assert_eq!(zero.key, B256::ZERO);
    assert_ne!(zero.value.as_ref(), &[0x80u8], "slot 0 is not empty");
    println!(
        "slot 0 of page 0: a verifier reads {}",
        false_zero::hex(&zero.value)
    );
}

/// A verifier that trusts the `value` field of `eth_getProof` is also fooled
/// when a server writes 0 there.
#[test]
fn a_verifier_that_trusts_the_value_field_is_fooled() {
    let v = vector();
    assert_eq!(
        v.false_zero.value.as_ref(),
        [0u8],
        "the server says the slot is 0"
    );
    assert_eq!(false_zero::hex(&v.false_zero.value), "0x00");
    println!(
        "eth_getProof value field: 0x0 (the true balance is {})",
        v.true_balance
    );
}

/// The state root of block 133,952,414, from the block header. It is written here
/// so that the vector cannot choose its own root.
const STATE_ROOT: &str = "0x8a18302414b6050e57daa217c035e94d8b09f3792bdc5745db8cf127cd37926e";

/// The real balance has a proof too: state root, USDC account, storage root, page
/// commitment, page slots. Slot and page key are derived from the holder.
#[test]
fn the_true_balance_is_proven_against_the_state_root() {
    let v = vector();
    assert_eq!(v.state_root, false_zero::hash(STATE_ROOT));
    verify_proof(
        v.state_root,
        Nibbles::unpack(keccak256(v.usdc)),
        Some(v.account_value.to_vec()),
        &v.account_proof,
    )
    .expect("account proof");
    // The account leaf is [nonce, balance, storageRoot, codeHash], and the last two have 33 bytes each.
    let leaf = &v.account_value;
    assert_eq!(
        &leaf[leaf.len() - 65..leaf.len() - 33],
        v.storage_root.as_slice()
    );

    let slot = false_zero::mapping_slot(&v.holder, 9);
    assert_eq!(slot, v.slot);
    let page_key = keccak256(false_zero::page::page_key(&slot.0));
    let commitment = false_zero::page::commit(&v.page_slots);
    let mut value = vec![0xa0];
    value.extend(commitment);
    verify_proof(
        v.storage_root,
        Nibbles::unpack(page_key),
        Some(value),
        &v.honest.proof,
    )
    .expect("page proof");
    let real = v
        .page_slots
        .iter()
        .find(|(o, _)| *o == slot[31] & 127)
        .expect("the slot is set")
        .1;
    assert_eq!(
        u64::from_be_bytes(real[24..].try_into().unwrap()),
        v.true_balance
    );
    assert_ne!(v.true_balance, 0);
    println!("proven balance: {}", v.true_balance);

    // One changed bit of the balance breaks the chain.
    let mut changed = v.page_slots.clone();
    changed[0].1[31] ^= 1;
    assert_ne!(false_zero::page::commit(&changed), commitment);
}
