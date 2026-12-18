# FROST Protocol-Layer Validation Gaps (Identity-Point SEC1 Prefix Corruption via `[0] ^= 0x01`, Missing Client `has_public_key`, Missing Server `server_id` Check)

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Missing `check_a_valid_point` & `validate_current_player_id` in server keygen: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/frost_cosigner_server.cpp#L164-L216
- Unsafe `[0] ^= 0x01` negation on `derived_client_public` and `R2`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/frost_cosigner_server.cpp#L372-L408
- Missing `check_a_valid_point` and `has_public_key` on FROST client: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/frost_cosigner_client.cpp#L143-L158 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/frost_cosigner_client.cpp#L210-L260
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Identity-Point Persistence & SEC1 Prefix Corruption (`frost_cosigner_server.cpp:180-206, 386-403`):**
   - `frost_cosigner` defines `check_a_valid_point` (calling `validate_non_infinity_point`), uses it only on `expected_public_key` during `add_user`, and never calls it on peer key shares (`client_key_share_message.X`, `server_message.X`), peer nonce commitments (`server_share.D/E`, `partial_signature.D/E`), or the combined nonce `R` (violating RFC 9591 §4.1/§5.3).
   - Because `schnorr_zkp_verify` accepts the identity point with witness `0` (§3.2), a malicious client can register `X_client = O` (`{0x00, ...}`) during keygen; the server persists `client_public_share = {0x00, ...}`.
   - On GF(p) curves (`SCHNORR_SECP256K1`, `SCHNORR_SECP256R1`, `SCHNORR_STARK`), whenever `derived_public_key` has an odd y-coordinate (~50% of keys) and the derivation path is empty (`delta == 0`), `L388` executes `derived_client_public[0] ^= 0x01`, mutating infinity `{0x00, ...}` into invalid compressed point encoding `{0x01, ...}` and causing `algebra->point_mul` (`L401`) to permanently fail master-key signing with `ELLIPTIC_CURVE_ALGEBRA_INVALID_POINT`.
   - Likewise, if a peer sends `D2 = E2 = O` (yielding `R2 = {0x00, ...}`), `L403` executes `R2[0] ^= 0x01` whenever `negated_R == true`, corrupting `R2` to `{0x01, ...}`.
2. **Missing `has_public_key` Guard on Client Signing (`frost_cosigner_client.cpp:210-260`):**
   - Unlike `frost_cosigner_server::generate_signature_share` (`L262`), `frost_cosigner_client::compute_partial_signature` never checks `key_metadata.has_public_key(algebra)`. Calling it before `verify_key_decommitment_and_proofs` uses `infinity_point` as `public_key` (producing bogus partial signatures on non-empty BIP32 paths or Ed25519; no key leakage because fresh random `(d, e)` are sampled per call).
3. **Missing `validate_current_player_id` on Server Keygen Round 3 (`frost_cosigner_server.cpp:164-178`):**
   - Unlike `generate_share_and_commit` and `generate_signature_share`, `verify_client_proofs_and_decommit_share_with_proof` never validates `server_id` against `_platform_service.get_id_from_keyid(key_id)`.

## Impact
On GF(p) FROST keys (~50% probability based on `X_server` y-parity), a malicious client registering `X_client = O` permanently breaks master-key signing with an invalid SEC1 prefix (`0x01`); unfinalized client keys can emit bogus partial signatures; mismatched `server_id` is accepted in Round 3.

## How to Verify
1. **Code Inspection:** Review frost_cosigner_server.cpp:180-206, 386-403 and frost_cosigner_client.cpp:210-260.
2. **Defensive Regression Tests (Catch2):** In `test/cosigner/frost_test.cpp`:
   - Pass `*algebra->infinity_point(algebra)` with a zero-witness Schnorr proof as `client_key_share_message.X` for `SCHNORR_SECP256K1`; observe keygen accepts it and master-key signing fails at `L401` whenever `X_server` has odd y.
   - Call `client.compute_partial_signature` immediately after `store_commitment_and_generate_proofs` (before `verify_key_decommitment_and_proofs`) with a non-empty derivation path; observe it succeeds instead of throwing `INTERNAL_ERROR`.

## Recommended Remediation
- Call `check_a_valid_point` on `client_key_share_message.X`, `server_message.X`, `common_public_key`, `server_share.D/E`, `partial_signature.D/E`, and combined `R`.
- Guard `[0] ^= 0x01` at `L388` and `L403` so byte 0 is toggled only when equal to `0x02` or `0x03`.
- Add `if (!key_metadata.has_public_key(algebra)) throw cosigner_exception(cosigner_exception::INTERNAL_ERROR);` in `frost_cosigner_client::compute_partial_signature`.
- Add `validate_current_player_id(key_id, server_id);` in `frost_cosigner_server::verify_client_proofs_and_decommit_share_with_proof`.
