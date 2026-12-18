# Out-of-Order `cmp_setup_service::generate_setup_proofs` Omits `players_info.size()` Validation & Retains `temp_data.k` (Conditional Schnorr Nonce Reuse)

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- `generate_setup_proofs` (loop-scoped replay guard & unzeroed `temp_data.k`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L177-L205
- Missing `commitments.size() == players_info.size()` check: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L894-L900
- Unchecked `.at()` on out-of-order Round 4: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L971
- Normative test mock returning empty map from `load_setup_commitments`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/test/cosigner/setup_test.cpp#L145-L149
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Missing Cardinality Check (`cmp_setup_service.cpp:896`):**
   - `verify_and_load_setup_decommitments` verifies only `if (decommitments.size() != commitments.size())`, omitting `commitments.size() != players_info.size()` (or `commitments.empty()`). Every other CMP setup round validates against `metadata.players_info.size()` (`store_setup_commitments:144`, `verify_setup_proofs:949`, `create_secret:286`).
2. **Loop-Scoped Replay Guard & Persistent `temp_data.k` (`cmp_setup_service.cpp:190-204`):**
   - The sole guard preventing repeated Schnorr proof generation with the same nonce `temp_data.k` (`if (temp_data.players_schnorr_R.find(i->first) != end()) throw;`) executes inside `for (auto i = decommitments.begin(); ...)`.
   - `temp_data.k` is never zeroed before `_key_persistency.store_setup_data(key_id, temp_data, true)` at `L203`, even though `k` is never needed again after `L202`.
3. **Out-of-Order Execution Flow:**
   - If `generate_setup_proofs(key_id, {}, proofs_1)` is called after Round 1 (`generate_setup_commitments`) and before Round 2 (`store_setup_commitments`) on a persistency where `load_setup_commitments` returns `{}` (as in `test/cosigner/setup_test.cpp:145-149`), `0 == 0` passes `L896`, the `decommitments` loop executes 0 times (leaving `players_schnorr_R` empty and `metadata.seed = {0}`), and `L202` generates a Schnorr proof $s_1 = k - c_1 x$ under `srid = {0}`.
   - When Rounds 2 and 3 subsequently execute normally, `players_schnorr_R` is still empty so `L194` does not fire, and `L202` reuses the exact same nonce $k$ under `srid` $= \bigoplus \text{seeds} \neq \{0\}$, emitting $s_2 = k - c_2 x$.
   - Additionally, calling Round 4 (`verify_setup_proofs`) before Round 3 reaches `temp_data.players_schnorr_R.at(i->first)` (`L971`), throwing an unhandled `std::out_of_range`.

## Impact
- **Long-Term Key Share Recovery (Conditional on §2.1/§2.2 Precondition):** Given two Schnorr proofs $(R, s_1)$ and $(R, s_2)$ with distinct challenges $c_1 \neq c_2$ reusing nonce $k$, the honest party's long-term private key share is algebraically recoverable as $x = (s_1 - s_2)(c_2 - c_1)^{-1} \bmod q$.
- **Precondition Note (`SECURITY-MODEL.md` §2.1, §2.2, §4.6):** Blocked if the transport layer strictly prevents out-of-order round invocation (§2.2) **or** if the production persistency throws from `load_setup_commitments` when commitments are absent (§2.1). Highlighted because the repository's own normative test mock (`setup_test.cpp:145-149`) does *not* throw on missing commitments, and `temp_data.k` unnecessarily persists after single use.

## How to Verify
1. **Code Inspection:** Inspect cmp_setup_service.cpp:894-900, L190-L204, and setup_test.cpp:145-149.
2. **Defensive Regression Test (Catch2):** In `test/cosigner/setup_test.cpp`:
   - After `generate_setup_commitments` (before `store_setup_commitments`), call `generate_setup_proofs(keyid, {}, proofs_1)` against the existing `setup_persistency` mock.
   - Observe that it returns without throwing (producing a valid Schnorr proof under zero seed) and that running `store_setup_commitments` + `generate_setup_proofs` afterward succeeds a second time using the identical `temp_data.k`.
   - After applying the fix, assert that out-of-order `generate_setup_proofs` throws `INVALID_PARAMETERS` and that `temp_data.k` is zeroed in persisted `setup_data` immediately after Round 3.

## Recommended Remediation
- Add `if (commitments.size() != players_info.size() || decommitments.size() != players_info.size()) throw_cosigner_exception(cosigner_exception::INVALID_PARAMETERS);` to `verify_and_load_setup_decommitments`.
- Check that `temp_data.k` is non-zero before generating the Schnorr proof, cleanse `temp_data.k` (`OPENSSL_cleanse`) **before** storing `temp_data` (`L203`), and persist `store_setup_data` before returning `proofs`.
- Replace `temp_data.players_schnorr_R.at(i->first)` (`L971`) with a `find()` check throwing `cosigner_exception::INVALID_PARAMETERS`.
