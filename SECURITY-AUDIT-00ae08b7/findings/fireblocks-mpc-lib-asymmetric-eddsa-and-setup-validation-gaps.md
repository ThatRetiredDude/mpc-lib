# Missing Input, Membership, Dimension, and Authorization-Hook Validations Across Asymmetric EdDSA, `upgrade_key_to_cmp`, and BAM Server Keygen

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Asymmetric EdDSA server missing single-client check & OOB `i->second[index]`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp#L104-L123 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner_server.cpp#L446-L484
- Asymmetric EdDSA `uint64_t` → `uint32_t` index truncation: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/include/cosigner/asymmetric_eddsa_cosigner_server.h#L28
- Asymmetric EdDSA client omitted `_service.on_start_signing` & `t == n` assumption (`Rs.end()` deref if `t == 1`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner_client.cpp#L81-L92 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/asymmetric_eddsa_cosigner_client.cpp#L174
- `cmp_setup_service::upgrade_key_to_cmp` missing `new_my_id` / `my_id` membership check (leading to `commitments.at(my_id)` crash) & `add_user_request` missing `THRESHOLD` check: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L561-L672 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L394-L410
- BAM server missing `peer_id == client_id` & `dimension == 2` check (16,384 modexps DoS): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner_server.cpp#L412-L463
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Asymmetric EdDSA Server (`asymmetric_eddsa_cosigner_server.cpp:104-123, 446-484`):**
   - `eddsa_sign_offline` never verifies that `players_ids` contains **exactly one** client (`_service.is_client_id`). If >1 client ID is present, `get_eddsa_signature` skips all client entries during vector-size validation (`L449`), then indexes `i->second[index]` unchecked on `L476` (OOB read / `SIGSEGV` on short/empty client vector).
   - `asymmetric_eddsa_signing_metadata::start_index` (`asymmetric_eddsa_cosigner_server.h:28`) and `commit_to_r`/`verify_commit_to_r` (`asymmetric_eddsa_cosigner.h:43-45`) silently truncate `uint64_t` presigning indices to `uint32_t`.
2. **Asymmetric EdDSA Client (`asymmetric_eddsa_cosigner_client.cpp:81-92, 174`):**
   - `eddsa_sign_offline` is the **only** signing entry point in the entire library that omits `_service.on_start_signing(...)` (silencing `players` via `(void)players;` at `L84`), breaking the authorization-hook contract documented in `platform_service.h:35` for integrators relying on `on_start_signing` across all signing services.
   - Assumes `metadata.t == metadata.n` without verifying it; on a `t == 1` key, `Rs` can be empty and `L174` (`first_player->second.size()`) dereferences `Rs.end()`.
3. **CMP `upgrade_key_to_cmp` & `add_user_request` (`cmp_setup_service.cpp:561-672, 394-410`):**
   - `upgrade_key_to_cmp` calls the private `generate_setup_commitments` overload directly without verifying `_service.get_id_from_keyid(new_key_id) ∈ new_players_ids` or `my_id ∈ old_players_ids`; omitting `new_my_id` causes Round 2 (`store_setup_commitments:166`) to throw an unhandled `std::out_of_range` at `commitments.at(my_id)`.
   - `add_user_request` (`L394-L410`) does not reject `(metadata.flags & THRESHOLD) != 0`, even though additively splitting raw Shamir shares cannot preserve the public key.
4. **BAM Server Keygen (`bam_ecdsa_cosigner_server.cpp:412-463`):**
   - `verify_client_proofs_and_decommit_share_with_proof` never validates `server_key_metadata.peer_id == client_id`.
   - Never checks `damgard_fujisaki_pub->dimension == 2` before `damgard_fujisaki_parameters_zkp_verify`. Because `damgard_fujisaki.c:694` allows `dimension <= 128` and `damgard_fujisaki_zkp.c:67` falls back to 128 repetitions for `dimension > 2`, a malicious client sending `dimension = 128` forces **$128 \times 128 = 16{,}384$ modular exponentiations** on the server before verification even finishes.

## Impact
Per-run crashes (`SIGSEGV` / unhandled `std::out_of_range`), amplified CPU exhaustion on BAM servers (16,384 modexps per keygen message), and inconsistent invocation of the integrator's `on_start_signing` hook on Asymmetric EdDSA clients (`SECURITY-MODEL.md` §4.3, §5.4).

## How to Verify
1. **Code Inspection:** Review each cited function against its sibling methods (e.g., compare `asymmetric_eddsa_cosigner_client.cpp:81-86` with `asymmetric_eddsa_cosigner_server.cpp:125`; compare `upgrade_key_to_cmp:603-671` with public `generate_setup_commitments:73-78`; inspect `bam_ecdsa_cosigner_server.cpp:440-463`).
2. **Defensive Regression Tests (Catch2):**
   - Send a serialized `damgard_fujisaki_pub` with `dimension = 128` (or mismatched `client_id`) to `bam_ecdsa_cosigner_server::verify_client_proofs_and_decommit_share_with_proof`; observe ZKP verification executes 128×128 exponentiations instead of rejecting immediately.
   - Call `upgrade_key_to_cmp` with `new_players_ids` omitting `new_my_id`, then call `store_setup_commitments`; observe unhandled `std::out_of_range`.
   - Assert `on_start_signing` is invoked during `asymmetric_eddsa_cosigner_client::eddsa_sign_offline` (currently fails).

## Recommended Remediation
- Enforce exactly one client ID in `asymmetric_eddsa_cosigner_server::eddsa_sign_offline` and validate every entry in `partial_sigs` inside `get_eddsa_signature`; widen `start_index` / index params to `uint64_t` (or explicitly bound `< UINT32_MAX`).
- Call `_service.on_start_signing(...)` and validate `metadata.t == metadata.n` and `!Rs.empty()` in `asymmetric_eddsa_cosigner_client::eddsa_sign_offline`.
- Verify `new_my_id ∈ new_players_ids` and `my_id ∈ old_players_ids` in `upgrade_key_to_cmp`; reject `THRESHOLD` keys in `add_user_request`.
- Enforce `server_key_metadata.peer_id == client_id` and `damgard_fujisaki_pub->dimension == 2` before ZKP verification in `bam_ecdsa_cosigner_server::verify_client_proofs_and_decommit_share_with_proof`.
