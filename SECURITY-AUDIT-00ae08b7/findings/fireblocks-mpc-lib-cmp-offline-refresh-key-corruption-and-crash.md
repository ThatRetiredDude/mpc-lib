# `cmp_offline_refresh_service::refresh_key` Tautological Validation Causes Permanent Key Corruption, Unhandled Crash, Stale `public_share`, and Threshold Key Destruction

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Subset `refresh_key_request` & missing `THRESHOLD` check: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_offline_refresh_service.cpp#L45-L75
- Tautological `validate_prfs_sizes` and unchecked `encrypted_seeds` / `.at()` in `refresh_key`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_offline_refresh_service.cpp#L77-L205
- Permanent backup overwrite in `refresh_key_fast_ack`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_offline_refresh_service.cpp#L207-L230
- Downstream `other.public_share` ZKP verification broken by stale metadata: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_signing_service.cpp#L201
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Tautological Completeness Check → Permanent Key/Presignature Corruption (`L77-L84, L92-L148, L225`):**
   - `refresh_key` checks only `encrypted_seeds.size() > metadata.n` and validates keys against `metadata.players_info`, never verifying that `encrypted_seeds` matches the exact peer set recorded in `player_id_to_seed` from `refresh_key_request`.
   - Inside the loop over `encrypted_seeds` (`L114-L147`), `other_prfs_*` and `mine_prfs_*` are pushed in lockstep, making `validate_prfs_sizes(mine_prfs_*, other_prfs_*, ...)` tautologically true even if `encrypted_seeds` is empty or omits a peer.
   - If a malicious peer omits its entry from one honest party's `encrypted_seeds` while delivering it to the remaining peers, the honest party skips that peer's blinding pair, computes an inconsistent `new_private_key` (where $\sum x_i' \neq x$) and inconsistent `(k, chi)` presignatures, returns the unchanged `metadata.public_key` without verifying public-share consistency, and permanently overwrites its key backup upon `refresh_key_fast_ack:225`.
2. **Unhandled `std::out_of_range` Crash (`L45, L98-L105, L139`):**
   - Because `refresh_key_request` permits subset refreshes (`players_ids.size() <= metadata.n`), `player_id_to_seed` contains only `players_ids \ {my_id}`. If `encrypted_seeds` contains any valid key member omitted from `refresh_key_request`, `L98-L105` passes (member exists in `metadata.players_info`), and `L139` calls `player_id_to_seed.at(player_id)`, throwing an unhandled `std::out_of_range` instead of `cosigner_exception`.
3. **Stale `metadata.players_info[j].public_share` Breaks Future Preprocessing/Online Signing:**
   - `refresh_key` rotates every party's `private_key` share $x_i \mapsto x_i'$ and existing preprocessed `(k, chi)` slots, but never updates `metadata.players_info[j].public_share`. Any subsequent CMP offline preprocessing or online signing verifies peers' `k_x_mta` ZKPs against `other.public_share` (`cmp_ecdsa_signing_service.cpp:201`), which remains at the pre-refresh $x_j \cdot G$, causing permanent `ZKP_VERIFICATION_FAILED` once existing presigning slots are exhausted.
4. **Missing `THRESHOLD` Flag Guard (`L45-L95`):**
   - Neither `refresh_key_request` nor `refresh_key` checks `(metadata.flags & THRESHOLD) == 0`. Applying zero-sum additive deltas ($\sum \delta_i = 0$) to Shamir/VSS shares breaks weighted Lagrange reconstruction ($\sum \lambda_i (x_i + \delta_i) \neq x$), permanently destroying threshold keys.

## Impact
- **Persistent Key Denial of Signing (`SECURITY-MODEL.md` §1.2.4, §4.1, §5.3):** Partial/mismatched `encrypted_seeds` permanently desynchronize the honest party's private share from the remaining co-signers; stale `public_share` breaks future preprocessing/online signing; refreshing a `THRESHOLD` key corrupts it permanently.
- **Co-Signer Crash (§4.3):** Unhandled `std::out_of_range` when `encrypted_seeds` includes a key member outside the subset passed to `refresh_key_request`.

## How to Verify
1. **Code Inspection:** Review cmp_offline_refresh_service.cpp: confirm that `mine_prfs_x` and `other_prfs_x` are both pushed inside the exact same `encrypted_seeds` loop, that `player_id_to_seed.size()` is never compared against `encrypted_seeds`, that `L139` uses unchecked `.at(player_id)`, and that `metadata.players_info` is never updated.
2. **Defensive Regression Tests (Catch2):** Extend `test/cosigner/ecdsa_offline_test.cpp`:
   - Pass an empty or subset `encrypted_seeds` map to `refresh_key` for one player in a 2-of-2 or 3-of-3 key; observe `refresh_key` succeeds without error and the resulting refreshed shares fail to reconstruct the public key / produce invalid signatures.
   - Run `refresh_key_request` with a 2-player subset of a 3-of-3 key and pass the 3rd player's ID in `encrypted_seeds` to `refresh_key`; observe an unhandled `std::out_of_range`.
   - After a normal `refresh_key`, attempt a new CMP online signing or new offline preprocessing batch; observe MtA ZKP verification fails due to stale `public_share`.

## Recommended Remediation
- Reject `(metadata.flags & THRESHOLD) != 0` in both `refresh_key_request` and `refresh_key`.
- In `refresh_key_request`, require `players_ids.size() >= 2` and `players_ids.count(my_id) == 1`.
- In `refresh_key`, verify exact set equality between `encrypted_seeds \ {my_id}` and `player_id_to_seed` (using `find()` and verifying each stored seed is `sizeof(commitments_sha256_t)` bytes) before mutating any share or presignature.
- Update peers' `public_share` points (or explicitly mark/forbid future MtA preprocessing/online signing if offline refresh is intended solely for pre-provisioned presignature pools).
