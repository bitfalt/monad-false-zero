# Report: a false zero from an unmodified Ethereum verifier on Monad storage

## Result

An unmodified Ethereum verifier reads the USDC balance of
`0x02ae4716b9d5d48db1445814b0ede39f5c28264b` at Monad block 133,952,414 as
zero. The balance is 165.183343 USDC.

Cause: since MIP-8, a Monad storage trie has one leaf per nonempty page of 128 slots,
under the key `keccak256(slot >> 7)`. An Ethereum verifier asks for
`keccak256(slot)`. For most slots no leaf sits at that key, so the proof of
absence is valid, and the verifier accepts "this slot is zero".

The claim, stated honestly: this is a **potential risk for an unmodified
Ethereum verifier or a future Monad `eth_getProof` that answers in the Ethereum
format**. It is not a bug in the Monad client. Monad documents that
Ethereum-format storage proofs do not apply, and `eth_getProof` returns
`Method not found` on `https://rpc.monad.xyz` today. MIP-8 says `eth_getProof`
"must be updated to return the modified proof structure".

## Checks, as measured

Measured with `alloy-trie` 0.9.9 (`verify_proof`). Helios uses the same crate (its
lock file has 0.9.8), but we did not run Helios. All
values are from the rebuilt trie of Monad's snapshot plus `eth_call` on
`https://rpc.monad.xyz`.

1. **The true balance agrees with the trie and with the node.** `eth_call` of
   `balanceOf(0x02ae4716...)` at block `0x7fbf39e`: result
   `0x0000000000000000000000000000000000000000000000000000000009d87f6f` =
   165,183,343 units. The leaf at `keccak256(slot >> 7)` commits to a page, and
   that page has the same value in this slot. `tests/vector.rs` proves it. Two other holders also agree (0.000002 and 477.236613 USDC).
2. **The unmodified verifier returns Ok for the proof of `keccak256(slot)`.**
   `verify_proof(storageRoot, Nibbles(keccak256(slot)), None, proof)` returns
   `Ok(())` for 20,156 of 20,156 nonzero USDC balances in `addresses.txt`
   (61,280 addresses, 32,092,672 pages in the USDC trie).
3. **The same proof is rejected against another root.** `verify_proof` returns
   `Err` for 20,156 of 20,156 when one bit of the root flips.
4. **For these USDC balances, the honest Monad proof is an error for the same
   verifier.** This is not true for every contract, see 5. `verify_proof` with the key `keccak256(slot)` and the proof of the
   page under `keccak256(slot >> 7)` returns
   `value mismatch at path Nibbles(0xa). got: Some(0xf90211a0...)` for 20,156 of
   20,156.
5. **For some small contracts, the honest proof also passes as zero.** The proof can
   end at a leaf or an extension with another path, and that is a valid proof of
   absence. Example: contract `0x6df212aa4547ff1dd0c573a8f434dc4ca5d5fa79` has one
   storage page. Its honest proof passes as zero for the nonzero slots 1, 3 and 5
   (slot 5 holds `0x2a300`). The server must still claim the value 0, because the
   true value gives an error. `tests/honest_zero.rs` checks this from the state root.
   An earlier version of this report said that the honest proof always gives an
   error. That was wrong.
6. **A verifier that trusts the `value` field is also fooled** when the server
   writes `0x0` there. `vector.json` carries `value: "0x0"` with the proof.
7. **A low slot is a second failure.** `keccak256(s)` is both the Ethereum key of
   slot `s` and the Monad key of page `s`. The vector shows this for slot 0. There `verify_proof` returns `Ok`
   with the page commitment `0xa0a16e42...095e38` as the value of slot 0: a wrong
   nonzero value.
8. The account proof is real: `verify_proof(stateRoot, keccak256(usdc),
   Some(accountRlp), accountProof)` is `Ok`, and the account leaf carries the
   storage root `0xbbba4456...ffcda`. State root
   `0x8a18302414b6050e57daa217c035e94d8b09f3792bdc5745db8cf127cd37926e` matches
   the block and the rebuild (`ROOT MATCHES`).

## What is new in this repo

- `vector.json` (27 KB): chain 143, block 133,952,414, state root, USDC
  storage root, holder, slot, true balance, `accountProof` (8 nodes),
  `storageProof` (key = slot, value `0x0`, 6 nodes under `keccak256(slot)`),
  `honestStorageProof`, `slotZero`, and the account fields of `eth_getProof`.
- `cargo test --release` checks the vector with `alloy-trie` (8 tests), the
  honest proof of a small contract (1 test) and the loopback pair (1 test). It needs no snapshot, and no network after the
  dependencies are fetched. `pageSlots` proves the real balance.
- `proof-server` (loopback JSON-RPC, answers `eth_getProof` with the false zero
  and forwards `eth_call` and `eth_getBlockByNumber` to `rpc.monad.xyz`) and
  `ethereum-client` (our own, JSON-RPC only: no leaf means zero). The
  client prints `FALSE ZERO ACCEPTED`, and `eth_call` on the same server prints
  165.183343 USDC. `tests/loopback.rs` runs both offline.
- `tools/` rebuilds the vectors and the count from Monad's snapshot. It does not
  build from this repo alone: it needs our snapshot reader, which is not published,
  and the address list. So the count of 20,156 is our measurement. The two vectors
  can be checked by anyone.

How to run: see `POC.md`.

## Deployed projects

A short GitHub code search found no deployed project that is affected. Queries:
`"monad" "eth_getProof" language:Rust` (5 hits, all foundry and generated RPC
lists), `eth_getProof monad` (135 hits, mostly docs), `monad "MIP-8" proof`
(87 hits, mostly notes and the MIP itself). This is a quick search, not an
audit.

## Limits

- One contract (USDC), one block, 61,280 addresses.
- The negative case in the sweep uses one modified root. `tests/vector.rs` also
  checks the vector against another root.
- The server is a local model of a Monad `eth_getProof`. It is not Monad's
  server. Monad answers `Method not found` today.
- The storage trie comes from our own rebuild of the state root from the leaves of
  Monad's public snapshot. That rebuild matches the block's state root.

Sent to `security@category.xyz` through nightmail (the message is kept outside this repo).

