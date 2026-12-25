# False zero on Monad storage

Since MIP-8, a Monad storage trie has one leaf per page of 128 slots, under `keccak256(slot >> 7)`. An Ethereum verifier looks under `keccak256(slot)`, finds no leaf, and accepts "this slot is zero".

`cargo run --release` tests alloy-trie 0.9.9, unmodified, on the USDC storage of mainnet block 133,952,414. Result: 20,156 nonzero balances, and a false zero accepted for all 20,156. The same proofs fail against another root.

Needs `../verified-reads/out/` (from `rebuild`) and `addresses.txt` (one address per line).

- Monad documents that Ethereum-format proofs do not apply and that `eth_getProof` is not supported. This is a silent failure in a verifier that ignores that, not a bug in the Monad client.
- We found no deployed verifier that is affected. The search was short.
