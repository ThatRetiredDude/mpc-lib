# Swapped Paillier Key-Size Header Checks in `deserialize_mta_range_zkp` + Unbounded CMP Setup Key Size Permanently Brick ECDSA Signing

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Unbounded Paillier key size in CMP setup: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L789-L799
- Prover serialization order `(prover_priv_n, verifier_pub_n)`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L184-L194
- Verifier deserialization order (swapped `(verifier_priv_n, prover_pub_n)`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L270-L289
- Related key-modulus swap (`ry` sampled mod `public_key->n` instead of `private_key->pub.n`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L493
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Asymmetric Key Sizes Permitted in Setup (`cmp_setup_service.cpp:795`):**
   - `deserialize_auxiliary_keys` validates only `paillier_public_key_size(paillier.get()) < PAILLIER_KEY_SIZE` (2048 bits), with no upper bound or equality check. A malicious peer submitting a valid 2056-bit or 3072-bit Blum Paillier key passes Paillier-Blum and Paillier-large-factors ZKP verification and completes key generation cleanly.
2. **Swapped Header Verification in `mta.cpp:187-190` vs `mta.cpp:277-287`:**
   - In `serialize_mta_range_zkp` (prover):
     - Field 1 (`paillier_priv_n_size`): `BN_num_bytes(prover_private_key->pub.n)` (the **prover's** modulus size).
     - Field 2 (`paillier_pub_n_size`): `BN_num_bytes(verifier_public_key->n)` (the **verifier's** modulus size).
   - In `deserialize_mta_range_zkp` (verifier):
     - Field 1 is checked against `BN_num_bytes(verifier_private_key->pub.n)` (the **verifier's** modulus size).
     - Field 2 is checked against `BN_num_bytes(prover_public_key->n)` (the **prover's** modulus size).
   - Whenever the two parties have different Paillier modulus byte lengths (`prover_n_size != verifier_n_size`), the two checks are mutually inverted, causing `deserialize_mta_range_zkp` to unconditionally throw `cosigner_exception::INVALID_PARAMETERS` (and causing every subsequent `proof.A` / `proof.By` / `proof.w` / `proof.wy` slice length to be inverted).
3. **Related Modulus Swap in Prover (`mta.cpp:493`):**
   - `mta_range_generate_zkp` samples `ry` modulo `public_key->n` (verifier's modulus) instead of `private_key->pub.n` (prover's modulus) when encrypting `proof.By` under `private_key->pub`.

## Impact
- **Persistent Denial of Signing (`SECURITY-MODEL.md` §4.1, §5.3):** A peer registering a valid >2048-bit Paillier key completes keygen cleanly, after which **no honest party can ever verify MtA responses** for that key in either CMP online or CMP offline ECDSA signing—permanently rendering the key unusable. (Because `deserialize_auxiliary_keys` also imposes no upper bound, an extremely large Paillier modulus also induces heavy CPU/memory exhaustion during setup ZKP verification.)

## How to Verify
1. **Code Inspection:** Compare `serialize_mta_range_zkp` (mta.cpp:184-194) directly against `deserialize_mta_range_zkp` (mta.cpp:270-289):
   - Prover passes `paillier_priv` = prover's key (`N_prover`) and `paillier_pub` = verifier's key (`N_verifier`), writing `[rp_n_size, N_prover, N_verifier]`.
   - Verifier passes `paillier_priv` = verifier's key (`N_verifier`) and `paillier_pub` = prover's key (`N_prover`), asserting header equals `[rp_n_size, N_verifier, N_prover]`.
2. **Defensive Regression Test (Catch2):** In `test/cosigner/ecdsa_online_test.cpp` or a unit test for `mta::response` + `mta::new_response_verifier`:
   - Generate a 2048-bit Paillier key for Player 1 and a 3072-bit Paillier key for Player 2.
   - Confirm CMP setup completes (or `mta::response` succeeds), then invoke `single_response_verifier::process(...)`; observe `deserialize_mta_range_zkp` throws `INVALID_PARAMETERS` because the two Paillier size header fields are swapped.

## Recommended Remediation
- In `deserialize_mta_range_zkp` (`mta.cpp:270-335`), swap the roles of `paillier_priv_n_size` and `paillier_pub_n_size` so Field 1 matches the prover's modulus (`other_paillier->n`) and Field 2 matches the verifier's modulus (`my_paillier->pub.n`), and align the deserialized field lengths (`A, By, w, wy`) accordingly.
- Fix `mta.cpp:493` to sample `ry` modulo `private_key->pub.n`.
- Enforce an exact or bounded Paillier key size in `cmp_setup_service::deserialize_auxiliary_keys` (`cmp_setup_service.cpp:795`).
