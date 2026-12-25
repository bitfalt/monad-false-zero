//! Shared pieces for the false-zero proof of concept.
//!
//! A Monad storage trie (MIP-8) has one leaf per page of 128 slots, under the
//! key `keccak256(slot >> 7)`. This module builds proof nodes in the two key
//! spaces, so the same leaves can be checked against an Ethereum verifier.
use alloy_primitives::{Bytes, keccak256};
use rayon::prelude::*;
use verified_reads::{Hash, page, trie};

/// One page leaf of a Monad storage trie: page key (32 B), slot count (1 B),
/// then 33 B records of (offset, value).
pub struct PageLeaf<'a>(pub &'a [u8]);

impl PageLeaf<'_> {
    pub fn key(&self) -> Hash {
        self.0[..32].try_into().unwrap()
    }
    pub fn slots(&self) -> Vec<(u8, Hash)> {
        self.0[33..]
            .as_chunks::<33>()
            .0
            .iter()
            .map(|s| (s[0], s[1..].try_into().unwrap()))
            .collect()
    }
    /// With MIP-8, the value of a page leaf is the page commitment, at slot 0.
    pub fn commitment(&self) -> Hash {
        page::commit(&self.slots())
    }
    /// The leaf value as it sits in the trie: one RLP string.
    pub fn value(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(33);
        trie::put_string(&mut v, &self.commitment());
        v
    }
}

/// RLP of a branch node: 16 children, then an empty value.
pub fn branch_node(children: &[Option<Hash>; 16]) -> Vec<u8> {
    let mut p = Vec::with_capacity(532);
    for c in children {
        trie::put_string(&mut p, c.as_ref().map_or(&[][..], |h| h));
    }
    p.push(0x80);
    trie::list(&p)
}

/// Proof nodes from `depth` toward `target`, in the subtrie of `leaves`
/// (sorted, distinct keys that share their first `depth` nibbles). Stops at a
/// leaf or at an empty child. For a key that is not in the trie, the nodes
/// show its absence.
pub fn path<L: Sync>(
    leaves: &[L],
    depth: usize,
    target: &Hash,
    key: &(impl Fn(&L) -> Hash + Sync),
    value: &(impl Fn(&L) -> Vec<u8> + Sync),
    out: &mut Vec<Bytes>,
) {
    let first = key(&leaves[0]);
    if leaves.len() == 1 {
        let mut p = Vec::with_capacity(150);
        trie::put_string(&mut p, &trie::hex_prefix(&first, depth, 64, true));
        trie::put_string(&mut p, &value(&leaves[0]));
        out.push(trie::list(&p).into());
        return;
    }
    let last = key(&leaves[leaves.len() - 1]);
    let split = (depth..64)
        .find(|i| trie::nibble(&first, *i) != trie::nibble(&last, *i))
        .expect("distinct keys");
    let mut children = [None; 16];
    let mut next = None;
    for part in leaves.chunk_by(|a, b| trie::nibble(&key(a), split) == trie::nibble(&key(b), split))
    {
        let n = trie::nibble(&key(&part[0]), split);
        children[n as usize] = Some(trie::subtrie(part, split + 1, key, value));
        if n == trie::nibble(target, split) {
            next = Some(part);
        }
    }
    let node = branch_node(&children);
    if split > depth {
        let mut p = Vec::with_capacity(70);
        trie::put_string(&mut p, &trie::hex_prefix(&first, depth, split, false));
        trie::put_string(&mut p, &keccak256(&node).0);
        out.push(trie::list(&p).into());
        if (depth..split).any(|i| trie::nibble(&first, i) != trie::nibble(target, i)) {
            return;
        }
    }
    out.push(node.into());
    if let Some(part) = next {
        path(part, split + 1, target, key, value, out);
    }
}

/// A Monad storage trie: the page leaves of one contract, with the hashes of
/// every node above them.
pub struct StorageTree<'a> {
    pub pages: Vec<PageLeaf<'a>>,
    /// Byte range of each 2-nibble prefix in `pages`.
    pub groups: Vec<(usize, usize)>,
    /// `levels[d]` holds the node hashes at depth `d`. `levels[0]` is the root.
    pub levels: Vec<Vec<Hash>>,
    pub top: usize,
    pub root: Hash,
}

impl<'a> StorageTree<'a> {
    /// `map` is the page file of `verified-reads` (`out/<TOKEN>.bin`).
    pub fn build(map: &'a [u8], top: usize) -> Self {
        let (mut pages, mut at) = (vec![], 0);
        while at < map.len() {
            let end = at + 33 + 33 * map[at + 32] as usize;
            pages.push(PageLeaf(&map[at..end]));
            at = end;
        }
        let prefix = |k: &Hash| (k[0] as usize) << 8 | k[1] as usize;
        let mut groups = vec![];
        let mut start = 0;
        for i in 0..pages.len() {
            if i + 1 == pages.len() || prefix(&pages[i + 1].key()) != prefix(&pages[i].key()) {
                groups.push((start, i + 1));
                start = i + 1;
            }
        }
        assert_eq!(groups.len(), 1 << (4 * top), "every prefix is used");
        let leaf_key = |l: &PageLeaf| l.key();
        let leaf_value = |l: &PageLeaf| l.value();
        let mut levels = vec![
            groups
                .par_iter()
                .map(|(a, b)| trie::subtrie(&pages[*a..*b], top, &leaf_key, &leaf_value))
                .collect::<Vec<Hash>>(),
        ];
        while levels[0].len() > 1 {
            let up = levels[0]
                .as_chunks::<16>()
                .0
                .iter()
                .map(|c| trie::branch(&std::array::from_fn(|i| Some(c[i]))))
                .collect();
            levels.insert(0, up);
        }
        let root = levels[0][0];
        Self {
            pages,
            groups,
            levels,
            top,
            root,
        }
    }

    pub fn find_page(&self, page_key: &Hash) -> Option<&PageLeaf<'a>> {
        self.pages
            .binary_search_by(|l| l.key().cmp(page_key))
            .ok()
            .map(|i| &self.pages[i])
    }

    /// Proof for `key` in the Monad layout (`keccak256(slot >> 7)`), i.e. a
    /// proof of a page leaf.
    pub fn page_proof(&self, page_key: &Hash) -> Vec<Bytes> {
        self.proof_for(page_key)
    }

    /// Proof for `key` as an Ethereum verifier asks for it (`keccak256(slot)`).
    /// The key is absent from the trie, so the proof shows an absence.
    pub fn absence_proof(&self, key: &Hash) -> Vec<Bytes> {
        self.proof_for(key)
    }

    fn proof_for(&self, key: &Hash) -> Vec<Bytes> {
        let leaf_key = |l: &PageLeaf| l.key();
        let leaf_value = |l: &PageLeaf| l.value();
        let p = (key[0] as usize) << 8 | key[1] as usize;
        let mut proof = Vec::new();
        for d in 0..self.top {
            let start = (p >> (4 * (self.top - d))) * 16;
            let children = std::array::from_fn(|i| Some(self.levels[d + 1][start + i]));
            proof.push(branch_node(&children).into());
        }
        let (a, b) = self.groups[p];
        path(
            &self.pages[a..b],
            self.top,
            key,
            &leaf_key,
            &leaf_value,
            &mut proof,
        );
        proof
    }
}
