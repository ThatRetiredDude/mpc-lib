# Permanent `_timing_map` Memory Leaks on Cancelled and Error-Aborted Signing Sessions

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- `cmp_ecdsa_online_signing_service` insert & missing erase in `cancel_signing`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L92, https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L156, and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L518-L521
- Contrast (correct erase in `eddsa_online_signing_service::cancel_signing`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/eddsa_online_signing_service.cpp#L415
- `asymmetric_eddsa_cosigner_server` insert with no `cancel_signing` or error cleanup: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp#L134 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp#L532-L547
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **CMP ECDSA Online Signing (`cmp_ecdsa_online_signing_service.cpp:92, 156, 518-521`):**
   - `txid` is inserted into `_timing_map` in `start_signing` (`MOBILE`, `L92`) or in `mta_response` (`!MOBILE`, `L156`—before peer requests/proofs are validated) and is only removed upon full completion in `get_cmp_signature` (`L505`).
   - `cancel_signing(const std::string& txid)` calls `_signing_persistency.delete_temporary_signing_data(txid)` but omits `_timing_map.erase(txid)` (compare `eddsa_online_signing_service.cpp:415`, which does call `_timing_map.erase(txid)`).
2. **Asymmetric EdDSA Server (`asymmetric_eddsa_cosigner_server.cpp:134, 536`):**
   - `eddsa_sign_offline` inserts `txid` into `_timing_map` at `L134`. Entries are removed only inside `finalize_signing` (`L536`) after full completion. The class provides no `cancel_signing` method and never removes entries on errors in `decommit_r`, `broadcast_r`, `broadcast_si`, or `get_eddsa_signature`.

## Impact
Every cancelled or error-aborted signing session permanently leaks a `std::map<std::string, uint64_t>` entry in `_timing_map`. A malicious peer repeatedly aborting signing sessions (e.g., submitting invalid proofs/commitments) causes unbounded memory growth in long-lived co-signer processes (`SECURITY-MODEL.md` §4.4, §5.4).

## How to Verify
1. **Code Inspection:** Compare cmp_ecdsa_online_signing_service.cpp:518-521 with eddsa_online_signing_service.cpp:412-416, and inspect asymmetric_eddsa_cosigner_server.cpp:134, 536.
2. **Defensive Regression Test:** Repeatedly start and cancel (or abort with an invalid peer proof) `cmp_ecdsa_online_signing_service` and `asymmetric_eddsa_cosigner_server` sessions with distinct `txid`s while inspecting `_timing_map` size (or RSS growth); confirm entries are never freed until the service object is destroyed.

## Recommended Remediation
- Add `_timing_map.erase(txid);` to `cmp_ecdsa_online_signing_service::cancel_signing` and move `_timing_map.insert(txid)` after input validation (or erase on exception).
- Add a `cancel_signing(const std::string& txid)` method calling `_timing_map.erase(txid)` and deleting temporary signing data to `asymmetric_eddsa_cosigner_server`, and erase on unrecoverable session aborts.
