//! For a contract with one storage page, the HONEST Monad proof also passes as
//! "slot is zero" under the Ethereum rule. Its only node is a leaf with another
//! path, and that is a valid proof of absence.
use alloy_primitives::{B256, Bytes, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use false_zero::{from_hex, hash, page, rlp, verify_mpt_proof};
use serde_json::Value;

const STATE_ROOT: &str = "0x8a18302414b6050e57daa217c035e94d8b09f3792bdc5745db8cf127cd37926e";

fn nodes(v: &Value) -> Vec<Bytes> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|n| from_hex(n.as_str().unwrap()).into())
        .collect()
}

#[test]
fn an_honest_proof_can_pass_as_zero() {
    let v: Value = serde_json::from_str(include_str!("../honest-zero.json")).unwrap();
    let text = |k: &str| v[k].as_str().unwrap();
    // The storage root is in the state.
    let leaf = from_hex(text("accountValue"));
    verify_proof(
        hash(STATE_ROOT),
        Nibbles::unpack(keccak256(from_hex(text("contract")))),
        Some(leaf.clone()),
        &nodes(&v["accountProof"]),
    )
    .expect("account proof");
    let root = hash(text("storageRoot"));
    assert_eq!(&leaf[leaf.len() - 65..leaf.len() - 33], root.as_slice());

    // The proof is honest: under the page key it holds the commitment of these slots.
    let slots: Vec<(u8, [u8; 32])> = v["pageSlots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["offset"].as_u64().unwrap() as u8,
                hash(s["value"].as_str().unwrap()).0,
            )
        })
        .collect();
    let mut value = vec![0xa0];
    value.extend(page::commit(&slots));
    let proof = nodes(&v["honestProof"]);
    let page_key = Nibbles::unpack(keccak256(B256::ZERO));
    verify_proof(root, page_key, Some(value), &proof).expect("honest page proof");

    let mut accepted = vec![];
    for (offset, real) in &slots {
        let mut slot = B256::ZERO;
        slot[31] = *offset;
        assert_ne!(*real, [0; 32]);
        let mut truth = vec![];
        rlp::put_uint(&mut truth, real);
        // The true value always fails, so a server must still claim zero.
        assert!(verify_mpt_proof(root, slot, Some(&truth), &proof).is_err());
        if verify_mpt_proof(root, slot, None, &proof).is_ok() {
            accepted.push(*offset);
        }
    }
    println!(
        "nonzero slots {:?}, accepted as zero: {accepted:?}",
        slots.iter().map(|s| s.0).collect::<Vec<_>>()
    );
    // Slot 0 shares its key with page 0, so there the leaf is found.
    assert_eq!(accepted, [1, 3, 5]);
}
