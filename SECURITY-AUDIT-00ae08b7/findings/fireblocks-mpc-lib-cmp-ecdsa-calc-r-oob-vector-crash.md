# Out-of-Bounds Vector Read (`SIGSEGV`) & Unhandled `std::out_of_range` in CMP ECDSA `calc_R` and `mta_verify`

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Unchecked `deltas` extra keys in `get_si`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L339-L354
- Unchecked `deltas` extra keys in `store_presigning_data`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L255-L270
- Unchecked `it->second[index]` and `data.public_data.at(it->first)` in `calc_R`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_signing_service.cpp#L231-L245
- Missing `ack != ZERO` check in online `mta_verify`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L258
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. In both `get_si` (`cmp_ecdsa_online_signing_service.cpp:339-354`) and `store_presigning_data` (`cmp_ecdsa_offline_signing_service.cpp:255-270`), validation iterates over `metadata.signers_ids` / `metadata.players_ids` to verify that every expected peer is present with the right vector length, but **never checks `deltas.size()`** or verifies that every key in `deltas` is in the expected signer set (contrast with `mta_response:135`, `mta_verify:232`, and `get_cmp_signature:437`).
2. `cmp_ecdsa_signing_service::calc_R` (`L231-L245`) iterates over `deltas` directly:
   - If `deltas` contains an unexpected key `extra_id != my_id` whose `std::vector<cmp_mta_deltas>` is empty or shorter than `index + 1`, `it->second[index].proof.size()` (`L235`) dereferences past the vector's backing storage (`SIGSEGV` / OOB read on x86_64/aarch64).
   - If `deltas[extra_id]` has `size() > index` with a 130-byte proof, `L242` calls `data.public_data.at(it->first)`, throwing an unhandled `std::out_of_range` instead of `cosigner_exception::INVALID_PARAMETERS`.
3. In `cmp_ecdsa_online_signing_service::mta_verify` (`L258`), `metadata.ack` is compared against peer `ack` without checking that `metadata.ack != ZERO`, so an out-of-order call with zero `ack` reaches `data.public_data.at(it->first)` and throws unhandled `std::out_of_range`.

## Impact
Per-run co-signer process crash (`SIGSEGV` or unhandled `std::out_of_range` if callers only catch `cosigner_exception`) from malformed `deltas` / `mta_responses` inputs (`SECURITY-MODEL.md` §4.3, §5.4).

## How to Verify
1. **Code Inspection:** Compare cmp_ecdsa_online_signing_service.cpp:339-354 and cmp_ecdsa_offline_signing_service.cpp:255-270 with cmp_ecdsa_signing_service.cpp:231-245.
2. **Defensive Regression Test (Catch2):** In `test/cosigner/ecdsa_online_test.cpp` and `ecdsa_offline_test.cpp`, insert an unexpected key `999999` mapped to an empty `std::vector<cmp_mta_deltas>{}` into `deltas` before calling `get_si` or `store_presigning_data`. Observe an OOB read / crash in `calc_R:235` (or unhandled `std::out_of_range` at `L242` if populated), whereas the fixed code throws `cosigner_exception::INVALID_PARAMETERS`.

## Recommended Remediation
- Validate in both `get_si` and `store_presigning_data` that every key in `deltas` belongs to `metadata.signers_ids` / `metadata.players_ids` (rejecting unknown keys with `cosigner_exception::INVALID_PARAMETERS`).
- Refactor `calc_R` to iterate over the validated signer set and use `.at(index)` / `find()`.
- Reject `metadata.ack == ZERO` at the start of `cmp_ecdsa_online_signing_service::mta_verify`.
