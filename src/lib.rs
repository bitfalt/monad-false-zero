//! A false zero from an unmodified Ethereum verifier on Monad storage (MIP-8).
//!
//! Since MIP-8, a Monad storage trie has one leaf per page of 128 slots, under
//! the key `keccak256(slot >> 7)`. An Ethereum verifier asks for
//! `keccak256(slot)`. For most slots no leaf sits at that key, so the proof of
//! absence is valid and the verifier accepts "this slot is zero".
//!
//! This crate holds the self-contained vector (`vector.json`) and the checks
//! that need no snapshot. `tools/` builds the vector from Monad's snapshot.
use alloy_primitives::{B256, Bytes, keccak256};
use alloy_trie::Nibbles;
use alloy_trie::proof::{ProofVerificationError, verify_proof};

pub mod page;

/// `keccak256(abi.encode(holder, map_slot))`: the Ethereum key of a mapping
/// entry.
pub fn mapping_slot(holder: &[u8; 20], map_slot: u64) -> B256 {
    let mut pre = [0u8; 64];
    pre[12..32].copy_from_slice(holder);
    pre[56..64].copy_from_slice(&map_slot.to_be_bytes());
    keccak256(pre)
}

pub fn from_hex(s: &str) -> Vec<u8> {
    let s = s.trim().trim_start_matches("0x");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn to_hex(b: impl AsRef<[u8]>) -> String {
    let b = b.as_ref();
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for b in b {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn hash(s: &str) -> B256 {
    B256::try_from(from_hex(s).as_slice()).expect("32 bytes")
}

/// Hex with a `0x` prefix, as JSON-RPC writes bytes.
pub fn hex(b: &[u8]) -> String {
    alloy_primitives::hex::encode_prefixed(b)
}

/// An `eth_getProof` response for one storage slot.
pub struct SlotProof {
    /// The `key` field: the raw slot in an `eth_getProof` response. For
    /// `honest`, the hashed page key `keccak256(slot >> 7)`.
    pub key: B256,
    /// The `value` field, as `eth_getProof` returns it.
    pub value: Bytes,
    /// The Merkle nodes in `proof`.
    pub proof: Vec<Bytes>,
}

/// One holder and its proof, from `vector.json`.
pub struct Vector {
    pub chain_id: u64,
    pub block_number: u64,
    pub state_root: B256,
    /// The storage root of USDC, from its account leaf.
    pub storage_root: B256,
    pub usdc: [u8; 20],
    pub holder: [u8; 20],
    pub slot: B256,
    pub page_key: B256,
    pub true_balance: u64,
    pub account_value: Bytes,
    pub account_proof: Vec<Bytes>,
    pub false_zero: SlotProof,
    /// The honest Monad proof: key `keccak256(slot >> 7)`, value = page commitment.
    pub honest: SlotProof,
    /// Slot 0: `keccak256(0)` is both the Ethereum key and the Monad page key.
    pub slot_zero: Option<SlotProof>,
    /// Every nonzero slot of the holder's page, as `(offset, value)`. They hash to
    /// the page commitment in `honest`, so they prove the balance.
    pub page_slots: Vec<(u8, [u8; 32])>,
}

/// Verify an `eth_getProof` storage proof by the Ethereum rule: the trie key is
/// `keccak256(slot)`, and a slot with no leaf has value zero. `None` means zero.
/// Our own wrapper around `alloy_trie`. Helios has a similar function in
/// `core/src/execution/proof.rs`; this repo does not run Helios.
pub fn verify_mpt_proof(
    root: B256,
    slot: B256,
    expected_value: Option<&[u8]>,
    proof: &[Bytes],
) -> Result<Option<Vec<u8>>, ProofVerificationError> {
    verify_proof(
        root,
        Nibbles::unpack(keccak256(slot)),
        expected_value.map(<[u8]>::to_vec),
        proof,
    )?;
    Ok(expected_value.map(<[u8]>::to_vec))
}

impl Vector {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let s = |k: &str| -> Result<String, String> {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(str::to_owned)
                .ok_or(format!("no field {k}"))
        };
        let n = |k: &str| -> Result<u64, String> {
            v.get(k)
                .and_then(|x| x.as_u64())
                .ok_or(format!("no number {k}"))
        };
        let bytes = |s: &str| -> Result<Bytes, String> {
            let h = s.trim_start_matches("0x");
            // eth_getProof writes zero as `0x0`: pad an odd number of digits.
            let h = if h.len().is_multiple_of(2) {
                h.to_owned()
            } else {
                format!("0{h}")
            };
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).map_err(|e| e.to_string()))
                .collect::<Result<Vec<u8>, String>>()
                .map(Bytes::from)
        };
        let b256 = |s: &str| -> Result<B256, String> {
            let b = bytes(s)?;
            B256::try_from(b.as_ref()).map_err(|_| format!("not 32 bytes: {s}"))
        };
        let addr = |s: &str| -> Result<[u8; 20], String> {
            let b = bytes(s)?;
            b.as_ref()
                .try_into()
                .map_err(|_| format!("not 20 bytes: {s}"))
        };
        let nodes = |k: &str| -> Result<Vec<Bytes>, String> {
            v.get(k)
                .and_then(|x| x.as_array())
                .ok_or(format!("no list {k}"))?
                .iter()
                .map(|x| bytes(x.as_str().ok_or(format!("not a string in {k}"))?))
                .collect()
        };
        let slot_proof = |o: &serde_json::Value| -> Result<SlotProof, String> {
            let get = |k: &str| {
                o.get(k)
                    .and_then(|x| x.as_str())
                    .map(str::to_owned)
                    .ok_or(format!("no field {k}"))
            };
            Ok(SlotProof {
                key: b256(&get("key")?)?,
                value: bytes(&get("value")?)?,
                proof: o
                    .get("proof")
                    .and_then(|x| x.as_array())
                    .ok_or("no proof")?
                    .iter()
                    .map(|x| bytes(x.as_str().ok_or("bad proof node")?))
                    .collect::<Result<Vec<_>, String>>()?,
            })
        };
        let honest = v.get("honestStorageProof").ok_or("no honestStorageProof")?;
        let slot_zero = v
            .get("slotZero")
            .filter(|o| !o.as_object().is_none_or(|m| m.is_empty()));
        Ok(Self {
            chain_id: n("chainId")?,
            block_number: n("blockNumber")?,
            state_root: b256(&s("stateRoot")?)?,
            storage_root: b256(&s("storageRoot")?)?,
            usdc: addr(&s("usdc")?)?,
            holder: addr(&s("holder")?)?,
            slot: b256(&s("slot")?)?,
            page_key: b256(&s("pageKey")?)?,
            true_balance: s("trueBalance")?
                .parse()
                .map_err(|e| format!("trueBalance: {e}"))?,
            account_value: bytes(&s("accountValue")?)?,
            account_proof: nodes("accountProof")?,
            false_zero: slot_proof(
                v.get("storageProof")
                    .and_then(|x| x.as_array())
                    .and_then(|x| x.first())
                    .ok_or("no storageProof")?,
            )?,
            honest: slot_proof(honest)?,
            slot_zero: slot_zero.map(slot_proof).transpose()?,
            page_slots: v
                .get("pageSlots")
                .and_then(|x| x.as_array())
                .ok_or("no pageSlots")?
                .iter()
                .map(|p| {
                    let offset = p.get("offset").and_then(|o| o.as_u64()).ok_or("offset")?;
                    let value = p.get("value").and_then(|x| x.as_str()).ok_or("value")?;
                    let offset = u8::try_from(offset).map_err(|e| e.to_string())?;
                    Ok((offset, b256(value)?.0))
                })
                .collect::<Result<_, String>>()?,
        })
    }
}

/// Minimal RLP for an account leaf, so a client can check the account proof.
pub mod rlp {
    pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
        if !(s.len() == 1 && s[0] < 0x80) {
            put_header(out, 0x80, s.len());
        }
        out.extend_from_slice(s);
    }

    /// A big-endian integer without its leading zeros.
    pub fn put_uint(out: &mut Vec<u8>, be: &[u8]) {
        let n = be.iter().take_while(|b| **b == 0).count();
        put_string(out, &be[n..]);
    }

    fn put_header(out: &mut Vec<u8>, base: u8, len: usize) {
        if len < 56 {
            out.push(base + len as u8);
        } else {
            let bytes = len.to_be_bytes();
            let bytes = &bytes[bytes.len() - (8 - len.leading_zeros() as usize / 8)..];
            out.push(base + 55 + bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }

    pub fn list(payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 4);
        put_header(&mut out, 0xc0, payload.len());
        out.extend_from_slice(payload);
        out
    }

    /// The leaf value of an Ethereum account: `[nonce, balance, storageRoot, codeHash]`.
    pub fn account(
        nonce: u64,
        balance: &[u8],
        storage_root: &[u8; 32],
        code_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut p = Vec::with_capacity(110);
        put_uint(&mut p, &nonce.to_be_bytes());
        put_uint(&mut p, balance);
        put_string(&mut p, storage_root);
        put_string(&mut p, code_hash);
        list(&p)
    }

    /// The value of a storage slot: the slot value as an RLP integer.
    pub fn storage_value(value: &[u8; 32]) -> Vec<u8> {
        let mut p = Vec::new();
        put_uint(&mut p, value);
        p
    }
}

/// One JSON-RPC call over plain HTTP (loopback). The body is the JSON request.
pub fn post_json(url: &str, body: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let rest = url
        .strip_prefix("http://")
        .ok_or(format!("not http: {url}"))?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut stream = std::net::TcpStream::connect(host).map_err(|e| format!("{host}: {e}"))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut out = String::new();
    stream.read_to_string(&mut out).map_err(|e| e.to_string())?;
    let (head, body) = out.split_once("\r\n\r\n").ok_or("no HTTP body")?;
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Err(format!("HTTP error: {}", head.lines().next().unwrap_or("")));
    }
    Ok(body.to_owned())
}
