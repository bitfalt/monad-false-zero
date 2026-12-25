//! Does an unmodified Ethereum verifier (alloy-trie) accept "this slot is zero"
//! for USDC balances that are not zero? Real mainnet storage, block 133952414.
//!
//! `cargo run --release`              offline: rebuilds the USDC storage trie
//!                                    from `../verified-reads/out/USDC.bin`
//! `cargo run --release -- --rpc`     also checks the balance with eth_call
use alloy_primitives::{B256, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use false_zero::{from_hex, mapping_slot, to_hex};
use false_zero_tools::StorageTree;
use verified_reads::Hash;

const USDC: &str = "754704bc059f8c67012fed69bc8a327a5aafb603";
const BLOCK: &str = "0x7fbf39e"; // 133952414
const RPC: &str = "https://rpc.monad.xyz";
const TOP: usize = 4;
const BALANCES_SLOT: u64 = 9;

fn eth_call_balance(holder: &str) -> String {
    let data = format!("0x70a08231000000000000000000000000{holder}");
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"0x{USDC}","data":"{data}"}},"{BLOCK}"]}}"#
    );
    let out = std::process::Command::new("curl")
        .args([
            "-s",
            "-m",
            "20",
            "-X",
            "POST",
            RPC,
            "-H",
            "content-type: application/json",
            "-d",
            &body,
        ])
        .output()
        .expect("curl");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let start = text.find(r#""result":""#).expect("result") + 10;
    text[start..start + 66].to_string()
}

fn main() {
    let rpc = std::env::args().any(|a| a == "--rpc");
    let map = std::fs::read(out_file("USDC.bin")).expect("USDC.bin");
    let tree = StorageTree::build(&map, TOP);
    let root: Hash = tree.root;
    // The storage root that the mainnet state root commits to.
    let accounts = std::fs::read(out_file("accounts.bin")).expect("accounts.bin");
    let usdc = keccak256(from_hex(USDC));
    let account = accounts
        .as_chunks::<136>()
        .0
        .iter()
        .find(|a| a[..32] == usdc[..])
        .expect("USDC account");
    assert_eq!(root[..], account[72..104], "storage root");
    println!(
        "USDC storage root {}, {} pages",
        to_hex(root),
        tree.pages.len()
    );

    let (mut held, mut accepted, mut rejected_elsewhere, mut honest_rejected) = (0, 0, 0, 0);
    let (mut shown, mut shown_honest) = (0, 0);
    for line in std::fs::read_to_string(root_file("addresses.txt"))
        .expect("addresses.txt")
        .lines()
    {
        let holder = line.trim().trim_start_matches("0x");
        if holder.is_empty() {
            continue;
        }
        let addr: [u8; 20] = from_hex(holder).try_into().unwrap();
        let slot = mapping_slot(&addr, BALANCES_SLOT);
        let page_key = keccak256(verified_reads::page::page_key(&slot)).0;
        let Some(page) = tree.find_page(&page_key) else {
            continue;
        };
        let Some((_, real)) = page.slots().into_iter().find(|(o, _)| *o == slot[31] & 127) else {
            continue;
        };
        if real == [0; 32] {
            continue;
        }
        held += 1;

        // What an Ethereum verifier asks for: the proof of keccak256(slot).
        let proof = tree.absence_proof(&keccak256(slot).0);
        let nibbles = Nibbles::unpack(B256::from(keccak256(slot)));
        let absent = verify_proof(B256::from(tree.root), nibbles, None, &proof).is_ok();
        accepted += absent as u32;
        let mut other = B256::from(tree.root);
        other.0[0] ^= 1;
        rejected_elsewhere += verify_proof(other, nibbles, None, &proof).is_err() as u32;

        // The honest Monad proof is for keccak256(slot >> 7) with a page value.
        let honest = tree.page_proof(&page_key);
        let honest_verdict = verify_proof(
            B256::from(tree.root),
            Nibbles::unpack(B256::from(keccak256(slot))),
            None,
            &honest,
        );
        honest_rejected += honest_verdict.is_err() as u32;

        let units = u64::from_be_bytes(real[24..].try_into().unwrap()) as f64 / 1e6;
        if shown < 3 {
            shown += 1;
            println!("0x{holder}: slot {} holds {units} USDC", to_hex(slot));
            println!("  alloy-trie accepts {{slot = 0}} for it: {absent}");
            if rpc {
                let got = eth_call_balance(holder);
                let n =
                    u64::from_str_radix(got.trim_start_matches("0x").trim_start_matches('0'), 16)
                        .unwrap_or(0);
                println!(
                    "  eth_call at {BLOCK}: {got} = {} USDC, same as the trie: {}",
                    n as f64 / 1e6,
                    n == u64::from_be_bytes(real[24..].try_into().unwrap())
                );
            }
        }
        if shown_honest < 1 {
            shown_honest += 1;
            println!(
                "  the honest proof under keccak256(slot >> 7) is an error for the same verifier:"
            );
            println!("  {}", honest_verdict.unwrap_err());
        }
    }
    println!(
        "{held} nonzero USDC balances: a false zero was accepted for {accepted}, and rejected against another root for {rejected_elsewhere}"
    );
    println!(
        "the honest Monad proof is an error for the same verifier for {honest_rejected} of {held}"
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
