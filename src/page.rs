//! MIP-8 page commitments (128 slots, one storage trie leaf).
type Hash = [u8; 32];

const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const ROOT: u32 = 8;
const DERIVE_KEY_MATERIAL: u32 = 64;
const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// BLAKE3 compression of one block with counter 0.
fn compress(cv: &[u32; 8], block: &[u8; 64], len: u32, flags: u32) -> [u32; 8] {
    let mut m: [u32; 16] =
        std::array::from_fn(|i| u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap()));
    let mut s = [0u32; 16];
    s[..8].copy_from_slice(cv);
    s[8..12].copy_from_slice(&IV[..4]);
    s[14] = len;
    s[15] = flags;
    let g = |s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32| {
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
        s[d] = (s[d] ^ s[a]).rotate_right(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(12);
        s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
        s[d] = (s[d] ^ s[a]).rotate_right(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_right(7);
    };
    for round in 0..7 {
        if round != 0 {
            m = std::array::from_fn(|i| m[PERMUTATION[i]]);
        }
        for i in 0..4 {
            g(&mut s, i, 4 + i, 8 + i, 12 + i, m[2 * i], m[2 * i + 1]);
        }
        for i in 0..4 {
            g(
                &mut s,
                i,
                4 + (i + 1) % 4,
                8 + (i + 2) % 4,
                12 + (i + 3) % 4,
                m[8 + 2 * i],
                m[9 + 2 * i],
            );
        }
    }
    std::array::from_fn(|i| s[i] ^ s[i + 8])
}

fn bytes(words: [u32; 8]) -> Hash {
    let mut out = [0; 32];
    for (o, w) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn join(a: &Hash, b: &Hash) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(a);
    out[32..].copy_from_slice(b);
    out
}

/// `slot >> 7`, big endian.
pub fn page_key(slot: &Hash) -> Hash {
    std::array::from_fn(|i| {
        if i == 0 {
            slot[0] >> 7
        } else {
            slot[i - 1] << 1 | slot[i] >> 7
        }
    })
}

/// Commitment of a page from its nonzero slots `(offset, value)`.
pub fn commit(slots: &[(u8, Hash)]) -> Hash {
    static LEAF_IV: std::sync::LazyLock<[u32; 8]> = std::sync::LazyLock::new(|| {
        compress(
            &IV,
            &join(b"ultra_merkle_pair_leaf_domain___", &[0; 32]),
            64,
            DERIVE_KEY_MATERIAL,
        )
    });
    let mut bitmap = 0u128;
    let mut pairs = [None::<[Hash; 2]>; 64];
    for (offset, value) in slots {
        assert!(
            *value != [0; 32] && bitmap >> offset & 1 == 0,
            "zero or repeated slot"
        );
        bitmap |= 1 << offset;
        pairs[*offset as usize / 2].get_or_insert([[0; 32]; 2])[*offset as usize % 2] = *value;
    }
    assert!(bitmap != 0);
    let mut level: Vec<Option<Hash>> = pairs
        .iter()
        .map(|p| p.map(|[a, b]| bytes(compress(&LEAF_IV, &join(&a, &b), 64, DERIVE_KEY_MATERIAL))))
        .collect();
    while level.len() > 1 {
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| match (pair[0], pair[1]) {
                (Some(a), Some(b)) => Some(bytes(compress(
                    &IV,
                    &join(&a, &b),
                    64,
                    CHUNK_START | CHUNK_END,
                ))),
                (a, b) => a.or(b), // a lone node moves up without a hash
            })
            .collect();
    }
    let mut block = [0; 64];
    block[..16].copy_from_slice(&bitmap.to_le_bytes());
    block[16..48].copy_from_slice(&level[0].unwrap());
    bytes(compress(&IV, &block, 48, CHUNK_START | CHUNK_END | ROOT))
}
