//! Writes `vector.json`: one holder, one false zero, everything an Ethereum
//! verifier needs, and small enough to commit.
//!
//! `cargo run --release --bin vector` (needs `../verified-reads/out/`).
use alloy_primitives::{B256, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use false_zero::{from_hex, hash, mapping_slot, to_hex};
use false_zero_tools::{StorageTree, path};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use verified_reads::{Hash, page, snapshot, trie};

const USDC: &str = "754704bc059f8c67012fed69bc8a327a5aafb603";
const HOLDER: &str = "02ae4716b9d5d48db1445814b0ede39f5c28264b";
const BLOCK: u64 = 133952414;
const CHAIN: u64 = 143;
const STATE_ROOT: &str = "8a18302414b6050e57daa217c035e94d8b09f3792bdc5745db8cf127cd37926e";
const TOP: usize = 4;
const BALANCES_SLOT: u64 = 9;

fn hexes(nodes: &[alloy_primitives::Bytes]) -> Vec<Value> {
    nodes.iter().map(|n| Value::String(to_hex(n))).collect()
}

fn main() {
    let state_root = hash(STATE_ROOT);
    let accounts_raw = std::fs::read(out_file("accounts.bin")).expect("accounts.bin");
    let accounts: Vec<snapshot::Account> = accounts_raw
        .as_chunks::<136>()
        .0
        .iter()
        .map(|a| snapshot::Account {
            key: a[..32].try_into().unwrap(),
            address: [0; 20],
            nonce: u64::from_le_bytes(a[32..40].try_into().unwrap()),
            balance: a[40..72].try_into().unwrap(),
            storage_root: a[72..104].try_into().unwrap(),
            code_hash: a[104..136].try_into().unwrap(),
        })
        .collect();
    drop(accounts_raw);
    assert!(
        accounts.windows(2).all(|w| w[0].key < w[1].key),
        "accounts.bin is sorted"
    );

    // State trie: shard n holds the accounts whose key starts with byte n.
    let key = |a: &snapshot::Account| a.key;
    let rlp = |a: &snapshot::Account| a.rlp();
    let mut shards: Vec<(usize, usize)> = Vec::with_capacity(256);
    let mut start = 0;
    for i in 0..accounts.len() {
        if i + 1 == accounts.len() || accounts[i + 1].key[0] != accounts[i].key[0] {
            shards.push((start, i + 1));
            start = i + 1;
        }
    }
    assert_eq!(shards.len(), 256, "every account shard is used");
    let tops: Vec<Hash> = shards
        .iter()
        .map(|(a, b)| trie::subtrie(&accounts[*a..*b], 2, &key, &rlp))
        .collect();
    let level: Vec<Hash> = tops
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| trie::branch(&std::array::from_fn(|i| Some(c[i]))))
        .collect();
    let top16: [Option<Hash>; 16] = std::array::from_fn(|i| Some(level[i]));
    let root = trie::branch(&top16);
    assert_eq!(root, state_root, "state root of block {BLOCK}");

    // The account leaf and its proof.
    let usdc_key = keccak256(from_hex(USDC)).0;
    let usdc = accounts
        .iter()
        .find(|a| a.key == usdc_key)
        .expect("USDC account");
    let n0 = usdc_key[0] as usize;
    let mut account_proof = vec![];
    let children = std::array::from_fn(|i| Some(level[i]));
    account_proof.push(false_zero_tools::branch_node(&children).into());
    let children = std::array::from_fn(|i| Some(tops[16 * (n0 >> 4) + i]));
    account_proof.push(false_zero_tools::branch_node(&children).into());
    let (a, b) = shards[n0];
    path(
        &accounts[a..b],
        2,
        &usdc_key,
        &key,
        &rlp,
        &mut account_proof,
    );
    let account_nibbles = Nibbles::unpack(B256::from(usdc_key));
    verify_proof(
        B256::from(state_root),
        account_nibbles,
        Some(usdc.rlp()),
        &account_proof,
    )
    .expect("account proof");

    // The storage trie of USDC, and the holder's balance slot.
    let map = std::fs::read(out_file("USDC.bin")).expect("USDC.bin");
    let tree = StorageTree::build(&map, TOP);
    assert_eq!(tree.root, usdc.storage_root, "storage root");
    let addr: [u8; 20] = from_hex(HOLDER).try_into().unwrap();
    let slot = mapping_slot(&addr, BALANCES_SLOT);
    let page_key = keccak256(page::page_key(&slot)).0;
    let leaf = tree.find_page(&page_key).expect("page of the holder");
    let (_, value) = leaf
        .slots()
        .into_iter()
        .find(|(o, _)| *o == slot[31] & 127)
        .expect("slot in page");
    let balance = u64::from_be_bytes(value[24..].try_into().unwrap());
    assert!(balance > 0);

    // 1. The proof of absence under keccak256(slot): what an Ethereum verifier asks for.
    let slot_key = keccak256(slot).0;
    let false_zero_proof = tree.absence_proof(&slot_key);
    let absent = verify_proof(
        B256::from(tree.root),
        Nibbles::unpack(B256::from(slot_key)),
        None,
        &false_zero_proof,
    );
    assert!(absent.is_ok(), "false zero: {absent:?}");

    // 2. The honest Monad proof under keccak256(slot >> 7): value is the page commitment.
    let honest_proof = tree.page_proof(&page_key);
    verify_proof(
        B256::from(tree.root),
        Nibbles::unpack(B256::from(page_key)),
        Some(leaf.value()),
        &honest_proof,
    )
    .expect("honest proof");
    let honest_for_ethereum = verify_proof(
        B256::from(tree.root),
        Nibbles::unpack(B256::from(slot_key)),
        None,
        &honest_proof,
    );
    assert!(
        honest_for_ethereum.is_err(),
        "an Ethereum verifier rejects the honest proof"
    );

    // 3. Slot 0 of page 0: the Ethereum key and the Monad key are both keccak256(0),
    // so a verifier reads the page commitment as the value of slot 0.
    let zero_key = keccak256([0u8; 32]).0;
    let mut slot_zero = BTreeMap::new();
    if let Some(page0) = tree.find_page(&zero_key) {
        let proof = tree.page_proof(&zero_key);
        verify_proof(
            B256::from(tree.root),
            Nibbles::unpack(B256::from(zero_key)),
            Some(page0.value()),
            &proof,
        )
        .expect("slot zero proof");
        assert_eq!(zero_key, keccak256([0u8; 32]).0);
        slot_zero.insert("key", Value::String(to_hex([0u8; 32])));
        slot_zero.insert("value", Value::String(to_hex(page0.value())));
        slot_zero.insert("proof", Value::Array(hexes(&proof)));
    }

    let out = json!({
        "chainId": CHAIN,
        "blockNumber": BLOCK,
        "blockNumberHex": format!("0x{BLOCK:x}"),
        "stateRoot": to_hex(state_root),
        "usdc": format!("0x{USDC}"),
        "storageRoot": to_hex(usdc.storage_root),
        "holder": format!("0x{HOLDER}"),
        "slot": to_hex(slot),
        "pageKey": to_hex(page_key),
        "trueBalance": balance.to_string(),
        "trueBalanceUnits": format!("{}.{:06}", balance / 1_000_000, balance % 1_000_000),
        "accountValue": to_hex(usdc.rlp()),
        "accountProof": hexes(&account_proof),
        "account": {
            "nonce": format!("0x{:x}", usdc.nonce),
            "balance": format!("0x{:x}", u64::from_be_bytes(usdc.balance[24..].try_into().unwrap())),
            "codeHash": to_hex(usdc.code_hash),
        },
        "storageProof": [{
            "key": to_hex(slot),
            "value": "0x0",
            "proof": hexes(&false_zero_proof),
        }],
        "honestStorageProof": {
            "key": to_hex(page_key),
            "value": to_hex(leaf.value()),
            "proof": hexes(&honest_proof),
        },
        "slotZero": slot_zero,
    });
    let text = serde_json::to_string_pretty(&out).unwrap();
    std::fs::write(root_file("vector.json"), &text).unwrap();
    println!("vector.json: {} bytes", text.len());
    println!(
        "  holder 0x{HOLDER} holds {balance} units of USDC in slot {}",
        to_hex(slot)
    );
    println!(
        "  accountProof: {} nodes, storageProof: {} nodes",
        account_proof.len(),
        false_zero_proof.len()
    );
    println!(
        "  honest proof rejected under keccak256(slot): {}",
        honest_for_ethereum.unwrap_err()
    );
}

/// A file of `../verified-reads/out/`.
fn out_file(name: &str) -> String {
    format!(
        "{}/../../verified-reads/out/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// A file at the root of this repo.
fn root_file(name: &str) -> String {
    format!("{}/../{name}", env!("CARGO_MANIFEST_DIR"))
}
