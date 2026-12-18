# HD Derivation Bugs in `hd_derive.cpp` (Error Shadowing, Uninitialized `derived_pubkey`, and Silent Hardened-Path Bypass with `ZERO` Private Key)

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Hardened-index check skipped whenever `derive_private == true`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/blockchain/mpc/hd_derive.cpp#L64-L79
- Uninitialized `derived_pubkey` on empty path & `retval` variable shadowing: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/blockchain/mpc/hd_derive.cpp#L136-L172
- MPC callers passing `ZERO` as `privkey` to `derive_private_*`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/frost_cosigner.cpp#L210, https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner.cpp#L274, https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_signing_service.cpp#L286, https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/eddsa_online_signing_service.cpp#L269, and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner.cpp#L34
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Variable Shadowing Swallows Specific Error Codes (`hd_derive.cpp:154-160`):**
   ```cpp
   hd_derive_status retval = HD_DERIVE_ERROR_GENERAL;
   for (uint32_t i=0; i < path_len; i++){
       hd_derive_status retval = derive_next_key_level_(...);
       if (HD_DERIVE_SUCCESS != retval) { goto cleanup; }
   }
   ```
   Redeclaring `hd_derive_status retval` inside the loop shadows the outer `retval`, so any failure jumps to `cleanup` and always returns `HD_DERIVE_ERROR_GENERAL` instead of the actual status (`HD_DERIVE_ERROR_HARDENED_PUBLIC`, `HD_DERIVE_ERROR_OUT_OF_MEMORY`, etc.).
2. **Uninitialized `derived_pubkey` on Empty Path (`hd_derive.cpp:140-144`):**
   When `!path || !path_len`, `derive_private_and_public_keys` copies `privkey` to `derived_privkey` and immediately returns `HD_DERIVE_SUCCESS` without copying `pubkey` to `derived_pubkey` (contrast `derive_public_key_generic:109-113`, which does copy `pubkey`).
3. **Hardened-Path Bypass When MPC Callers Pass `privkey = ZERO` (`hd_derive.cpp:64-79`):**
   FROST, BAM, CMP ECDSA, Online EdDSA, and Asymmetric EdDSA all compute public-only BIP-32 tweaks by calling `derive_private_and_public_keys` / `derive_private_key_generic` with `privkey = ZERO` (`{0}`). Because `derive_private == true`, `hd_derive.cpp:77` never triggers `HD_DERIVE_ERROR_HARDENED_PUBLIC`; instead, `hash_for_derive` (`L66-L68`) silently runs `BIP32Hash(..., 0, ZERO)` on hardened indices ($\ge \text{0x80000000}$), producing non-standard derived keys that disagree with BIP-32 and `derive_public_key_generic`.

## Impact
Callers passing an empty path to `derive_private_and_public_keys` read uninitialized stack memory from `derived_pubkey`; callers passing hardened path components in MPC signing silently derive non-BIP-32 keys that mismatch standard public-key derivation (`derive_public_key_generic`); specific derivation errors are masked.

## How to Verify
1. **Code Inspection:** Read hd_derive.cpp:64-79 and L136-L172.
2. **Defensive Regression Tests (Catch2):** In `test/blockchain/` or `test/cosigner/`:
   - Call `derive_private_and_public_keys` with `path_len = 0` and pre-filled `0xAA` bytes in `derived_pubkey`; observe `derived_pubkey` remains `0xAA` upon `HD_DERIVE_SUCCESS`.
   - Pass a hardened child index (`0x80000000`) to `frost_cosigner::derivation_key_delta` (or `derive_private_and_public_keys` with `privkey = ZERO`); observe it returns `HD_DERIVE_SUCCESS` instead of rejecting the hardened index.

## Recommended Remediation
- Remove the duplicate `hd_derive_status` declaration on `hd_derive.cpp:156` so the outer `retval` is assigned.
- Copy `memcpy(derived_pubkey, pubkey, COMPRESSED_PUBLIC_KEY_SIZE);` on `hd_derive.cpp:140-144` when `!path || !path_len`.
- Reject hardened indices (`(idx & 0x80000000U) != 0`) in MPC derivation wrappers (or introduce a dedicated `derive_public_key_delta` helper that passes `derive_private = false` for hashing while returning the accumulated scalar tweak).
