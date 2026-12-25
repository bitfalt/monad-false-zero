//! Writes `honest-zero.json`: a contract with one storage page, where the honest
//! Monad proof also passes as "slot is zero" under the Ethereum rule.
use alloy_primitives::{Bytes, keccak256};
use false_zero::{from_hex, hash, to_hex};
use false_zero_tools::{branch_node, path};
use serde_json::json;
use verified_reads::{Hash, page, snapshot, trie};

const CONTRACT: &str = "6df212aa4547ff1dd0c573a8f434dc4ca5d5fa79";
const STATE_ROOT: &str = "8a18302414b6050e57daa217c035e94d8b09f3792bdc5745db8cf127cd37926e";

fn main() {
    let dir = std::env::args()
        .nth(1)
        .expect("usage: make-honest-zero SNAPSHOT_DIR");
    let address: [u8; 20] = from_hex(CONTRACT).try_into().unwrap();
    let target = keccak256(address).0;
    let (key, rlp) = (
        |a: &snapshot::Account| a.key,
        |a: &snapshot::Account| a.rlp(),
    );
    let raw = std::fs::read("../../verified-reads/out/accounts.bin")
        .or_else(|_| std::fs::read("../verified-reads/out/accounts.bin"))
        .expect("accounts.bin");
    let mut shards: Vec<Vec<snapshot::Account>> = (0..256).map(|_| vec![]).collect();
    for a in raw.as_chunks::<136>().0 {
        shards[a[0] as usize].push(snapshot::Account {
            key: a[..32].try_into().unwrap(),
            address: [0; 20],
            nonce: u64::from_le_bytes(a[32..40].try_into().unwrap()),
            balance: a[40..72].try_into().unwrap(),
            storage_root: a[72..104].try_into().unwrap(),
            code_hash: a[104..136].try_into().unwrap(),
        });
    }
    let tops: Vec<Hash> = shards
        .iter()
        .map(|s| trie::subtrie(s, 2, &key, &rlp))
        .collect();
    let level: Vec<Hash> = tops
        .as_chunks::<16>()
        .0
        .iter()
        .map(|c| trie::branch(&c.map(Some)))
        .collect();
    let root_children: [Option<Hash>; 16] = std::array::from_fn(|i| Some(level[i]));
    assert_eq!(
        trie::branch(&root_children),
        hash(STATE_ROOT).0,
        "state root"
    );
    let n = target[0] as usize;
    let second: [Option<Hash>; 16] = std::array::from_fn(|i| Some(tops[(n & 0xf0) + i]));
    let mut account_proof: Vec<Bytes> = vec![
        branch_node(&root_children).into(),
        branch_node(&second).into(),
    ];
    path(&shards[n], 2, &target, &key, &rlp, &mut account_proof);

    let shard = snapshot::shard(dir.as_ref(), target[0], &[address]).expect("shard");
    let account = shard
        .accounts
        .iter()
        .find(|a| a.address == address)
        .expect("account");
    let pages = &shard
        .pages
        .iter()
        .find(|p| p.0 == address)
        .expect("storage")
        .1;
    assert_eq!(pages.len(), 1, "one storage page");
    let (page_key, slots) = &pages[0];
    let (mut value, mut leaf) = (vec![], vec![]);
    trie::put_string(&mut value, &page::commit(slots));
    trie::put_string(&mut leaf, &trie::hex_prefix(page_key, 0, 64, true));
    trie::put_string(&mut leaf, &value);
    let hexes = |v: &[Bytes]| v.iter().map(to_hex).collect::<Vec<_>>();
    let out = json!({
        "chainId": 143, "blockNumber": 133952414, "stateRoot": format!("0x{STATE_ROOT}"),
        "contract": format!("0x{CONTRACT}"),
        "accountValue": to_hex(account.rlp()), "accountProof": hexes(&account_proof),
        "storageRoot": to_hex(account.storage_root),
        "pageSlots": slots.iter().map(|(o, v)| json!({"offset": o, "value": to_hex(v)})).collect::<Vec<_>>(),
        "honestProof": [to_hex(trie::list(&leaf))],
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
