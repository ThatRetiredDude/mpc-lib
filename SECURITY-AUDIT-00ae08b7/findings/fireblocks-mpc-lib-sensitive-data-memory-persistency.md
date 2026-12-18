# Widespread Sensitive-Data Memory Persistency (Missing `OPENSSL_cleanse` / `BN_clear` on Key Shares, ZKP Nonces, CRT Factors, and Refresh Seeds)

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
Key representative sites (full itemized list below):
- `mta.cpp` (`alpha_bin` directly yielding long-term share $x$): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L532-L548
- `bam_ecdsa_cosigner_client.cpp` (`plaintext_bin`, `exponent_bin` directly yielding $x_C$): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner_client.cpp#L458-L469
- `bam_well_formed_proof.cpp` (`alpha_bin`, `beta_bin` directly yielding $x_C$): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_well_formed_proof.cpp#L276-L313
- `pedersen.c` (`scalar` cleansed only on error path, skipped on normal success return): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/pedersen.c#L75-L115
- `range_proofs.c` (`alpha_bin` yielding BAM server share $x_S$, `beta` yielding signing nonce): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/range_proofs.c#L394-L583 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/range_proofs.c#L2953-L3181
- `utils.cpp` & `cmp_setup_service.cpp` (decrypted/split shares, persisted `temp_data.k`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/utils.cpp#L76-L128 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L202-L515
- `prf.h` & `cmp_offline_refresh_service.cpp` (refresh seeds & `SHA256_CTX`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/include/cosigner/prf.h#L17-L35 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_offline_refresh_service.cpp#L68-L195
- `algebra_utils.c` (`crt_mod_exp` `mod_p`/`mod_q` factoring server Paillier $N$) & `paillier_commitment.c`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/algebra_utils/algebra_utils.c#L293-L320 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/paillier_commitment/paillier_commitment.c#L1174-L1217
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings

### A. Never-Zeroed Raw Stack/Heap Byte Buffers & Structs (Definitively Persist After Return)
1. **CMP MtA (`mta.cpp:532-548`):** Raw stack `elliptic_curve256_scalar_t alpha_bin` (`alpha mod q`) in `mta_range_generate_zkp` is never cleansed. Because `z1 = e * x + alpha` is published on the wire, `alpha_bin` directly yields the honest party's long-term private share $x = (z_1 - \alpha) e^{-1} \bmod q$.
2. **BAM Client Signing (`bam_ecdsa_cosigner_client.cpp:458-459`, `bam_well_formed_proof.cpp:313`):** Heap `byte_vector_t`s `plaintext_bin` ($u$), `exponent_bin` ($v$), `alpha_bin`, and `beta_bin` are freed without `OPENSSL_cleanse` / `byte_vector_cleaner`. Either `(plaintext_bin, exponent_bin)` directly or `(alpha_bin, beta_bin)` with public `(z1, z2, e)` recovers the client's long-term ECDSA share $x_C = u v^{-1} - m r^{-1} - \delta \bmod q$.
3. **BAM Server Signing (`bam_ecdsa_cosigner_server.cpp:812, 898-905`):** Raw stack `elliptic_curve256_scalar_t hash_shift` is overwritten with $(h + k_S)^{-1}$ and never cleansed.
4. **Pedersen Commitments (`pedersen.c:75, 109-115`):** `pedersen_commitment_two_generators_create_commitment` cleanses stack `scalar` (holding BAM blinding scalars `gamma`, `gamma_p`, $v \bmod q$) only in `cleanup:` on error, skipping `OPENSSL_cleanse` on the normal `return COMMITMENTS_SUCCESS;` path at `L109`.
5. **ZKP Range Proofs (`range_proofs.c:394/542-583`, `880/1085-1086`, `2953/3175-3181`):** Stack `alpha_bin` is never cleansed in `range_proof_paillier_exponent_zkpok_generate` or `range_proof_paillier_commitment_encrypt_exponent_zkpok_generate` (recovering the BAM server's long-term ECDSA share $x_S$), and stack `beta` is never cleansed in `range_proof_diffie_hellman_zkpok_generate` (recovering signing nonces $k_i$ / $\gamma_i$).
6. **Add-User / Setup (`utils.cpp:76, 127`, `cmp_setup_service.cpp:202, 420-426, 514`):** Heap `byte_vector_t share` and `share_bytes` holding plaintext additive key shares are freed uncleansed; `add_user_request` (`L420-L426`) skips cleansing `share` if an exception is thrown; `generate_setup_proofs` (`L202`) never clears one-time Schnorr nonce `temp_data.k` before re-persisting `setup_data`.
7. **Offline Refresh (`cmp_offline_refresh_service.cpp:68-195`, `include/cosigner/prf.h:17-35`):** Secret refresh seeds (`seed`, `seed_vec`, `decrypt_seed`, `seed_from_player`, `seed_sent_to_player`, `player_id_to_seed`), PRF deltas `val`, and `class prf`'s `SHA256_CTX _ctx` (no destructor; local `ctx` in `prf::run()` also uncleansed) are never zeroed.
8. **FROST, Ed25519, HD Derivation, Schnorr, VSS, Paillier Commitment/ZKP:**
   - `frost_cosigner_server.cpp:413-428`: raw stack `s` holds server nonce/partial signature uncleansed on exception/abort.
   - `ed25519_algebra.c:645-668, 907-927`: `point_mul` never cleanses `le_exp`; `ed25519_algebra_sign` never cleanses `hash`/`hash_ctx` and omits cleansing `k` on early error.
   - `hd_derive.cpp:74, 150-171`: `hmac_sha_result hash`, chaincodes, and partial `derived_privkey` on error are never cleansed.
   - `paillier_commitment.c:1694-1705`: `paillier_commitment_commitment_free` calls `free(commitment->randomizer_exponent)` without `OPENSSL_cleanse`.
   - `paillier_zkp.c:966` (`random_bytes`), `schnorr.c:42-44` (`k` on early `generator_mul` error), `verifiable_secret_sharing.c:87` (`coefficient` on error).

### B. Non-Secure `BN_CTX` & Unzeroed Intermediates Across Caller-Owned Contexts
*(Note: OpenSSL's `BN_CTX_free()` invokes `BN_clear_free()` on pooled `BIGNUM`s at final teardown, but `BN_CTX_end()` does **not** clear them, so intermediates persist in non-`mlock`ed heap across multi-block loops and caller-owned context lifetimes unless explicitly `BN_clear()`'d or allocated via `BN_CTX_secure_new()`.)*
- `algebra_utils.c:293-320` (`crt_mod_exp`) & `paillier_commitment.c:1174-1217` (`paillier_commitment_decrypt_openssl_internal`): leave `mod_p = c^{\phi(N)} \bmod p^2` (where $\gcd(\text{mod}_p - 1, N) = p$ factors the BAM server's 3072-bit Paillier key) and `tmp` unzeroed in the caller's multi-block loop `BN_CTX_new()` (`bam_ecdsa_cosigner_server.cpp:748`).
- `paillier_commitment.c:1885-1922`: computes unused secret CRT inverse `qinvp = q^{-1} mod p` into non-secure `BN_CTX_new()` without `BN_clear`.
- `damgard_fujisaki_zkp.c:365-449`: `challenge_bn` holds `priv->lambda` verbatim when `challenge_bitlength == 1`; `damgard_fujisaki.c:182-236` (`tmp1`, `tmp2`); `paillier.c:1072-1134, 1715-1758` (`paillier_decrypt` `msg`, `paillier_mul` `bn_b`); `paillier_zkp.c:128-278, 530-632` (`r`, `M = N^{-1} \bmod \phi(N)`); `ring_pedersen.c:993-1328`; `verifiable_secret_sharing.c:48-128, 509-552` (`polynom`, `sum`, `y_value`); `bam_ecdsa_cosigner_client.cpp:469, 614` (`lambda0`).

## Impact
Under `SECURITY-MODEL.md` §4.2 & §5.3, secret material persists in stack/heap memory beyond the computation that requires it. If paired with any separate memory-disclosure primitive, core dump, swap file, or heap-reuse leak, uncleansed buffers (`alpha_bin`, `plaintext_bin`/`exponent_bin`, `mod_p`, plaintext `share` vectors, `challenge_bn`) directly recover long-term ECDSA key shares or factor long-term Paillier moduli.

## How to Verify
1. **Static Inspection:** Inspect each cited line range and compare against neighboring functions that *do* cleanse correctly (e.g., `pedersen.c:109` vs `L114`; `range_proofs.c:580` vs `L1085`; `paillier.c:863` vs `L1128`; `utils.cpp:127` vs `cmp_setup_service.cpp:431`).
2. **Dynamic Verification:** Under a debugger (`lldb`/`gdb`) or unit test with a custom allocator/post-return stack inspection, break immediately after `pedersen_commitment_two_generators_create_commitment`, `mta_range_generate_zkp`, `bam_well_formed_proof::generate_signature_proof`, or `decrypt_and_rebuild_private_share` and confirm non-zero secret bytes remain in the freed heap chunk / stack frame.

## Recommended Remediation
- Wrap all secret `byte_vector_t` instances in `utils::byte_vector_cleaner`, convert raw stack `elliptic_curve256_scalar_t` variables to RAII `elliptic_curve_scalar` / `scalar_cleaner`, and cleanse `pedersen.c:scalar` prior to the `L109` success return.
- Add `~prf() { OPENSSL_cleanse(&_ctx, sizeof(_ctx)); }` and cleanse local `ctx` in `prf::run()`.
- Switch secret-handling functions to `BN_CTX_secure_new()` / `BN_CTX_guard(true)`, explicitly `BN_clear()` all secret intermediates (especially `crt_mod_exp`'s `mod_p`/`mod_q`, `paillier_decrypt`'s `msg`, `damgard_fujisaki_zkp.c`'s `challenge_bn`, and `range_proofs.c`'s `alpha_bin`/`beta`) in `cleanup:` blocks, and remove the dead `qinvp` calculation in `paillier_commitment.c:1922`.
