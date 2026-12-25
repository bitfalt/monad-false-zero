//! A small client that applies the Ethereum rule to `eth_getProof`: JSON-RPC only,
//! no Monad-aware code. It is not Helios. It trusts the state root of its RPC.
//!
//! It reads a USDC balance slot the way Ethereum tools do:
//! `eth_getProof`, then `verify_mpt_proof`, with the trie key `keccak256(slot)`
//! and the rule "no leaf means zero". It answers 0 for a holder that has USDC.
//!
//! `cargo run --release --bin ethereum-client -- --rpc http://127.0.0.1:18545`
use alloy_primitives::{B256, Bytes, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use false_zero::{from_hex, mapping_slot, post_json, rlp, to_hex, verify_mpt_proof};
use serde_json::{Value, json};

const BALANCES_SLOT: u64 = 9;

fn rpc(url: &str, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }).to_string();
    let text = post_json(url, &body)?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{method}: {e}"))?;
    match v.get("error") {
        Some(e) => Err(format!("{method}: {e}")),
        None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
    }
}

fn bytes(v: &Value) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or("not a string")?;
    let h = s.trim_start_matches("0x");
    let h = if h.len().is_multiple_of(2) {
        h.to_owned()
    } else {
        format!("0{h}")
    };
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn nodes(v: &Value) -> Result<Vec<Bytes>, String> {
    v.as_array()
        .ok_or("not a list")?
        .iter()
        .map(|n| bytes(n).map(Bytes::from))
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut url = "http://127.0.0.1:18545".to_string();
    let mut block = "0x7fbf39e".to_string();
    let mut holder = "0x02ae4716b9d5d48db1445814b0ede39f5c28264b".to_string();
    let mut token = "0x754704bc059f8c67012fed69bc8a327a5aafb603".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--rpc" => url = args[i + 1].clone(),
            "--block" => block = args[i + 1].clone(),
            "--holder" => holder = args[i + 1].clone(),
            "--token" => token = args[i + 1].clone(),
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    let fail = |e: String| -> ! {
        eprintln!("error: {e}");
        std::process::exit(1)
    };
    let chain = rpc(&url, "eth_chainId", json!([])).map(|c| c.as_str().unwrap_or("?").to_owned());
    let header = match rpc(&url, "eth_getBlockByNumber", json!([block, false])) {
        Ok(h) => h,
        Err(e) => fail(format!("no block header: {e}")),
    };
    let state_root: B256 = match bytes(&header["stateRoot"])
        .ok()
        .and_then(|b| B256::try_from(b.as_slice()).ok())
    {
        Some(r) => r,
        None => fail(format!("no stateRoot in the block header: {header}")),
    };
    println!(
        "chain {:?}, block {}, state root {}",
        chain
            .as_ref()
            .map(|c| u64::from_str_radix(c.trim_start_matches("0x"), 16).ok())
            .ok(),
        header["number"].as_str().unwrap_or(&block),
        to_hex(state_root)
    );

    // The query: the balance of `holder` in `token`.
    let token_hex = token.trim_start_matches("0x").to_lowercase();
    let holder_bytes: [u8; 20] = from_hex(&holder).try_into().expect("holder");
    let slot = mapping_slot(&holder_bytes, BALANCES_SLOT);
    println!(
        "slot {} = keccak256(abi.encode({holder}, {BALANCES_SLOT}))",
        to_hex(slot)
    );

    let proof = rpc(
        &url,
        "eth_getProof",
        json!([format!("0x{token_hex}"), [to_hex(slot)], block]),
    )
    .unwrap_or_else(|e| fail(e));
    let field = |name: &str| {
        bytes(&proof[name])
            .unwrap_or_else(|e| fail(format!("eth_getProof has no usable {name}: {e}")))
    };
    let word = |name: &str| -> [u8; 32] {
        field(name)
            .try_into()
            .unwrap_or_else(|_| fail(format!("{name} does not have 32 bytes")))
    };
    let account_proof =
        nodes(&proof["accountProof"]).unwrap_or_else(|e| fail(format!("accountProof: {e}")));
    let storage_proof = nodes(&proof["storageProof"][0]["proof"])
        .unwrap_or_else(|e| fail(format!("storageProof: {e}")));
    let storage_hash = B256::from(word("storageHash"));

    // 1. The account leaf is in the state trie.
    let nonce: u64 = u64::from_str_radix(
        proof["nonce"]
            .as_str()
            .unwrap_or("0x0")
            .trim_start_matches("0x"),
        16,
    )
    .unwrap_or(0);
    let balance = field("balance");
    if balance.len() > 32 {
        fail("balance is too long".into());
    }
    let mut balance32 = [0u8; 32];
    balance32[32 - balance.len()..].copy_from_slice(&balance);
    let code_hash = word("codeHash");
    let leaf = rlp::account(nonce, &balance32, &storage_hash.0, &code_hash);
    verify_proof(
        state_root,
        Nibbles::unpack(keccak256(from_hex(&token_hex))),
        Some(leaf),
        &account_proof,
    )
    .unwrap_or_else(|e| fail(format!("account proof: {e}")));
    println!(
        "account proof: Ok ({} nodes), storage root {}",
        account_proof.len(),
        to_hex(storage_hash)
    );

    // 2. The storage slot, by the Ethereum rule: check the value of the response,
    // and a zero value means "no leaf".
    let reported = bytes(&proof["storageProof"][0]["value"])
        .unwrap_or_else(|e| fail(format!("storage value: {e}")));
    let mut expected = Vec::new();
    rlp::put_uint(&mut expected, &reported);
    let expected = reported.iter().any(|b| *b != 0).then_some(expected);
    let value = verify_mpt_proof(storage_hash, slot, expected.as_deref(), &storage_proof)
        .unwrap_or_else(|e| fail(format!("storage proof: {e}")));
    println!(
        "storage proof: Ok ({} nodes), value field 0x{}, verified value {}",
        storage_proof.len(),
        reported
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        match &value {
            None => "None (zero)".to_string(),
            Some(v) => to_hex(v),
        }
    );

    // 3. What the balance really is, from the same server.
    let found = value
        .map(|_| reported.iter().fold(0u128, |n, b| n << 8 | u128::from(*b)))
        .unwrap_or(0);
    let data = format!(
        "0x70a08231000000000000000000000000{}",
        holder.trim_start_matches("0x")
    );
    let truth = rpc(
        &url,
        "eth_call",
        json!([{ "to": format!("0x{token_hex}"), "data": data }, block]),
    );
    let units = match truth.and_then(|t| bytes(&t)) {
        Ok(b) => b.iter().fold(0u128, |n, b| n << 8 | u128::from(*b)),
        Err(e) => {
            println!("the client reads balance = {found}");
            fail(format!("no verdict: the real balance is unknown ({e})"))
        }
    };
    println!(
        "the client reads balance = {found}, eth_call on the same server says {units} ({})",
        units as f64 / 1e6
    );
    if found == 0 && units != 0 {
        println!("FALSE ZERO ACCEPTED");
    } else {
        println!("no false zero");
        std::process::exit(2);
    }
}
