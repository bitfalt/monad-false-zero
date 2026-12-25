//! Does an unmodified Ethereum verifier (alloy-trie) accept "this slot is zero"
//! for USDC balances that are not zero? Real mainnet storage, block 133952414.
use alloy_primitives::{B256, Bytes, keccak256};
use alloy_trie::{Nibbles, proof::verify_proof};
use rayon::prelude::*;
use verified_reads::{Hash, page, trie};

const TOP: usize = 4;
type Leaf<'a> = &'a [u8]; // page key, slot count, then (offset, value)s

fn key(l: &Leaf) -> Hash {
    l[..32].try_into().unwrap()
}
fn slots(l: &Leaf) -> Vec<(u8, Hash)> {
    l[33..].chunks_exact(33).map(|s| (s[0], s[1..].try_into().unwrap())).collect()
}
fn value(l: &Leaf) -> Vec<u8> {
    let mut v = vec![];
    trie::put_string(&mut v, &page::commit(&slots(l)));
    v
}
fn branch_node(children: &[Option<Hash>; 16]) -> Vec<u8> {
    let mut p = vec![];
    children.iter().for_each(|c| trie::put_string(&mut p, c.as_ref().map_or(&[][..], |h| h)));
    p.push(0x80);
    trie::list(&p)
}

/// Nodes from depth `depth` toward `target`, until a leaf or an empty child.
fn path(leaves: &[Leaf], depth: usize, target: &Hash, out: &mut Vec<Bytes>) {
    let first = key(&leaves[0]);
    if leaves.len() == 1 {
        let mut p = vec![];
        trie::put_string(&mut p, &trie::hex_prefix(&first, depth, 64, true));
        trie::put_string(&mut p, &value(&leaves[0]));
        return out.push(trie::list(&p).into());
    }
    let last = key(&leaves[leaves.len() - 1]);
    let split = (depth..64).find(|i| trie::nibble(&first, *i) != trie::nibble(&last, *i)).unwrap();
    let mut children = [None; 16];
    let mut next = None;
    for part in leaves.chunk_by(|a, b| trie::nibble(&key(a), split) == trie::nibble(&key(b), split)) {
        let n = trie::nibble(&key(&part[0]), split);
        children[n as usize] = Some(trie::subtrie(part, split + 1, &key, &value));
        if n == trie::nibble(target, split) {
            next = Some(part);
        }
    }
    let node = branch_node(&children);
    if split > depth {
        let mut p = vec![];
        trie::put_string(&mut p, &trie::hex_prefix(&first, depth, split, false));
        trie::put_string(&mut p, &verified_reads::keccak(&node));
        out.push(trie::list(&p).into());
        if (depth..split).any(|i| trie::nibble(&first, i) != trie::nibble(target, i)) {
            return;
        }
    }
    out.push(node.into());
    if let Some(part) = next {
        path(part, split + 1, target, out);
    }
}

fn main() {
    let map = unsafe { memmap2::Mmap::map(&std::fs::File::open("../verified-reads/out/USDC.bin").unwrap()).unwrap() };
    let (mut leaves, mut at): (Vec<Leaf>, _) = (vec![], 0);
    while at < map.len() {
        let end = at + 33 + 33 * map[at + 32] as usize;
        leaves.push(&map[at..end]);
        at = end;
    }
    let prefix = |k: &Hash| (k[0] as usize) << 8 | k[1] as usize;
    let groups: Vec<&[Leaf]> = leaves.chunk_by(|a, b| prefix(&key(a)) == prefix(&key(b))).collect();
    assert_eq!(groups.len(), 1 << (4 * TOP), "every prefix is used");
    // levels[d] has the hashes at depth d.
    let mut levels = vec![groups.par_iter().map(|g| trie::subtrie(g, TOP, &key, &value)).collect::<Vec<Hash>>()];
    while levels[0].len() > 1 {
        let up = levels[0].chunks_exact(16).map(|c| trie::branch(&std::array::from_fn(|i| Some(c[i])))).collect();
        levels.insert(0, up);
    }
    let root = B256::from(levels[0][0]);
    // The storage root that the mainnet state root commits to.
    let accounts = std::fs::read("../verified-reads/out/accounts.bin").unwrap();
    let usdc = keccak256(hex("754704bc059f8c67012fed69bc8a327a5aafb603"));
    let account = accounts.chunks_exact(136).find(|a| a[..32] == usdc[..]).unwrap();
    assert_eq!(root[..], account[72..104], "storage root");
    println!("USDC storage root {root}, {} pages", leaves.len());

    let (mut held, mut accepted, mut rejected_elsewhere, mut shown) = (0, 0, 0, 0);
    for line in std::fs::read_to_string("addresses.txt").unwrap().lines() {
        let mut pre = [0u8; 64];
        pre[12..32].copy_from_slice(&hex(line.trim().trim_start_matches("0x")));
        pre[63] = 9;
        let slot = keccak256(pre);
        let k = verified_reads::keccak(&page::page_key(&slot));
        let Ok(i) = leaves.binary_search_by(|l| key(l).cmp(&k)) else { continue };
        let Some((_, real)) = slots(&leaves[i]).into_iter().find(|(o, _)| *o == slot[31] & 127) else { continue };
        held += 1;
        // Where an Ethereum verifier looks: keccak256(slot), not keccak256(slot >> 7).
        let target: Hash = keccak256(slot).0;
        let mut proof = vec![];
        let p = prefix(&target);
        for d in 0..TOP {
            let start = (p >> (4 * (TOP - d))) * 16;
            proof.push(branch_node(&std::array::from_fn(|i| Some(levels[d + 1][start + i]))).into());
        }
        path(groups[p], TOP, &target, &mut proof);
        let nibbles = Nibbles::unpack(B256::from(target));
        let absent = verify_proof(root, nibbles, None, &proof).is_ok();
        accepted += absent as u32;
        let mut other = root;
        other[0] ^= 1;
        rejected_elsewhere += verify_proof(other, nibbles, None, &proof).is_err() as u32;
        if shown < 3 && real[24..] != [0; 8] {
            shown += 1;
            let units = u64::from_be_bytes(real[24..].try_into().unwrap());
            println!("0x{}: slot {slot} holds {} USDC, alloy-trie accepts \"no such slot\": {absent}", line.trim().trim_start_matches("0x"), units as f64 / 1e6);
        }
    }
    println!("{held} nonzero USDC balances: a false zero was accepted for {accepted}, and rejected against another root for {rejected_elsewhere}");
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
