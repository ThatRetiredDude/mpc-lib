# Release-Build `std::map::end()` Dereference (`SIGSEGV`) in `eddsa_online_signing_service::store_commitments` on Threshold Subsets Omitting `my_id`

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Missing `my_id` membership check in `start_signing`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/eddsa_online_signing_service.cpp#L53-L66
- Debug-only `assert` before dereferencing `my_commit`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/eddsa_online_signing_service.cpp#L155-L163
- Release `-DNDEBUG` build configuration: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/CMakeLists.txt#L71-L73
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. `eddsa_online_signing_service` supports $t$-of-$n$ threshold keys (`metadata.flags & THRESHOLD`, tested in `test/cosigner/eddsa_online_test.cpp:482-512`).
2. `start_signing` (`L53-L66`) checks `players_ids.size() >= metadata.t` and checks that every element of `players_ids` exists in `metadata.players_info`, but **never verifies `players_ids.find(my_id) != players_ids.end()`**.
3. If a signing request for a valid subset of $t$ *other* players (e.g., `{2, 3}` on a 2-of-3 key) is sent to player `1`, `start_signing` succeeds and stores `data.signers_ids = {2, 3}`.
4. In `store_commitments`, `L133-L153` validates `commitments` against `data.signers_ids` (`{2, 3}`), so `auto my_commit = commitments.find(my_id);` returns `commitments.end()`. In Debug builds, `assert(my_commit != commitments.end())` (`L156`) triggers `SIGABRT`; in Release builds (`-DNDEBUG`), `L161` dereferences `my_commit->second[i].data` on `commitments.end()`, causing `SIGSEGV`.

## Impact
Co-signer process crash (`SIGSEGV` in Release builds, `SIGABRT` in Debug builds) on $t$-of-$n$ EdDSA keys whenever a threshold signing request omits the local player's ID (`SECURITY-MODEL.md` §4.3, §5.4).

## How to Verify
1. **Code Inspection:** Review eddsa_online_signing_service.cpp:53-66 and L155-L163. Note that `get_eddsa_signature` (`L341`) already checks `if (my_s == NULL)`, confirming this edge case was overlooked in `start_signing` and `store_commitments`.
2. **Defensive Regression Test (Catch2):** On a 2-of-3 threshold EdDSA key in `test/cosigner/eddsa_online_test.cpp`, call player `1`'s `start_signing` with `players_ids = {2, 3}` and then `store_commitments` with commitments from `{2, 3}`. Observe `SIGABRT` (Debug) or `SIGSEGV` (Release) at `L156`/`L161`; after fixing, assert `start_signing` throws `cosigner_exception::INVALID_PARAMETERS`.

## Recommended Remediation
- In `eddsa_online_signing_service::start_signing`, fetch `uint64_t my_id = _service.get_id_from_keyid(key_id);` and throw `cosigner_exception::INVALID_PARAMETERS` if `players_ids.find(my_id) == players_ids.end()`.
- Replace `assert(my_commit != commitments.end())` at `L156` with an explicit runtime check throwing `cosigner_exception::INVALID_PARAMETERS`.
