# False zero on Monad storage

Since MIP-8, a Monad storage trie has one leaf per nonempty page of 128 slots,
under the key `keccak256(slot >> 7)`. An unmodified Ethereum verifier asks for the key
`keccak256(slot)`. For most slots no leaf sits at that key, so the proof of
absence is valid, and the verifier accepts "this slot is zero".

This repo holds a self-contained vector for one holder at mainnet block
133,952,414 (27 KB). `cargo test` checks it with unmodified `alloy-trie` 0.9.9,
an Ethereum trie library. After `cargo` fetches the dependencies, no node and no
snapshot are needed. The vector also proves the real balance against the state
root. The state root itself comes from the block header of a public RPC.

```
cargo test --release          # the vector, offline
cargo test --release -- --nocapture   # with the printed values
```

- `POC.md`: how to run everything, the outputs, the limits.
- `REPORT.md`: the result, the checks, what remains.

```
vector.json            one holder: accountProof, storageProof (value 0), honestStorageProof
src/lib.rs             verify_mpt_proof (the Ethereum rule: no leaf means zero)
src/bin/proof-server.rs  loopback JSON-RPC server that answers eth_getProof with the false zero
src/bin/ethereum-client.rs our own small client with the Ethereum rule, reads the balance as 0
tests/vector.rs        the checks on vector.json
tests/loopback.rs      server and client, end to end on loopback
tests/honest_zero.rs   a contract whose honest proof passes as zero (honest-zero.json)
tools/                 builds the vectors and the count. Needs inputs that are not in this repo
```

Measured on USDC at block 133,952,414: 20,156 nonzero balances, a false zero
accepted for all 20,156, and the same proofs rejected against another root. For some
small contracts, the honest Monad proof also passes as zero (`tests/honest_zero.rs`).

## Limits

- This is a potential risk for an unmodified Ethereum verifier, or for a Monad
  `eth_getProof` that answers in the Ethereum format. MIP-8 states that
  `eth_getProof` must be updated, and Monad documents `eth_getProof` as not
  supported today. This is not a bug in the Monad client.
- The vector is one slot of one contract. The count covers USDC only.
- No deployed verifier that is affected was found. The search was short.
