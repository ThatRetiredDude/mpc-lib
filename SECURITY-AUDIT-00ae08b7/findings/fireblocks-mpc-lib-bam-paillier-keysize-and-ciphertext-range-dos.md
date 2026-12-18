# BAM Client Setup & Keygen Validation Gaps (Missing Ciphertext Range `C < N^2`, Unbounded Server Key Size, and Trailing-Byte `assert`) Cause Permanent Signing Failure & Pre-ZKP CPU/Crash DoS

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Missing `C < N^2` and ciphertext length bounds in `paillier_commitment_exponent_zkpok_verify`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/range_proofs.c#L3398-L3490
- Debug `assert` and `2 * paillier_n_size` padding in `genarate_zkpok_seed_internal`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/range_proofs.c#L125-L155
- Signing failure on `BN_bn2binpad(encrypted_share, tmp, BN_num_bytes(n2))` & hardcoded 3072-bit serialization: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_well_formed_proof.cpp#L185-L221 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_well_formed_proof.cpp#L59-L70
- Unbounded server key size in `bam_ecdsa_cosigner_client::verify_setup_proof` & persistence of `encrypted_server_share`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner_client.cpp#L170-L190 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner_client.cpp#L386-L431
- Trailing-byte `assert` and pre-ZKP `s^N / t^N` exponentiations up to 65,536 bits: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/paillier_commitment/paillier_commitment.c#L531-L599
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Unreduced Ciphertext ($C \ge N^2$) Accepted in Keygen, Permanently Breaking Signing (`range_proofs.c:3398-3490`, `bam_well_formed_proof.cpp:186, 217`):**
   - `paillier_commitment_exponent_zkpok_verify` checks only `is_coprime_fast(tmp1, paillier->n, ctx)` with **no upper bound** on `proof->ciphertext_len` and **no check** that `tmp1 < paillier->n2` (or `BN_num_bytes(tmp1) <= BN_num_bytes(paillier->n2)`).
   - `genarate_zkpok_seed_internal` hashes `ciphertext` padded to `2 * BN_num_bytes(n)` (`768` bytes for a 384-byte $N$), and `BN_mod_exp_mont` (`L3490`) silently reduces `tmp1` modulo $N^2$.
   - For any valid 3072-bit server modulus $N$ with 4+ leading zero bits ($3065 \le \text{bits}(N) \le 3068$), `paillier_commitment_public_bitsize` returns `BN_num_bytes(N) * 8 = 3072` (passing `bam_ecdsa_cosigner_client.cpp:185`), while `BN_num_bytes(N^2) == 767 < 768`.
   - A malicious server can supply a 768-byte unreduced `encrypted_server_share` $= C_{\text{valid}} + k N^2$ with a valid proof computed over its 768-byte hash. `paillier_commitment_exponent_zkpok_verify` returns `ZKP_SUCCESS`, and the honest client permanently stores the 768-byte ciphertext in `client_key_metadata.encrypted_server_share` (`L429`).
   - On **every** subsequent signing run, `bam_well_formed_proof.cpp:186, 217` computes `paillier_size_n2 = BN_num_bytes(paillier.n2)` (`767`) and calls `BN_bn2binpad(encrypted_share, tmp.data(), 767)`, which unconditionally fails (`-1`) and throws `ZKP_OUT_OF_MEMORY`.
   - Sending `ciphertext_len > 768` also triggers `assert((uint32_t)BN_num_bytes(ciphertext) <= 2 * paillier_n_size)` (`range_proofs.c:127`) in Debug builds (`SIGABRT`).
2. **Unbounded Server Paillier Commitment Key Size + Pre-ZKP CPU Exhaustion (`bam_ecdsa_cosigner_client.cpp:172, 185`, `paillier_commitment.c:595-599`):**
   - `verify_setup_proof` passes untrusted `setup.paillier_commitment_pub` directly to `paillier_commitment_public_key_deserialize`, which accepts `n_len` up to `PAILLIER_COMMITMENTS_MAX_KEY_SIZE = 8192` bytes (**65,536 bits**) and immediately computes $s^N \bmod N^2$ and $t^N \bmod N^2$ (`L595-L599`) **before** any ZKP check or key-size check—enabling severe CPU exhaustion from a single forged setup message.
   - Line 185 checks only `paillier_public_key_size < 3072` (no equality/upper bound), whereas `bam_well_formed_proof.cpp:369` hardcodes `PAILLIER_COMMITMENT_BITSIZE` (3072 bits), causing `BN_bn2binpad(proof.D, ptr, 768)` (`L67`) to fail on every signing run if the server used a valid >3072-bit modulus.
3. **Peer-Triggerable `assert()` & Trailing-Byte Acceptance (`paillier_commitment.c:539-543`):**
   - `paillier_commitment_public_key_deserialize` uses `assert(buffer_len == needed_len); if (buffer_len < needed_len) goto cleanup;`. Appending a single trailing byte aborts assert-enabled builds (`SIGABRT`) and is silently ignored in Release builds.

## Impact
- **Persistent Client Signing Failure & Corrupted Key Metadata (`SECURITY-MODEL.md` §4.1, §4.2, §5.3):** Completed BAM key generation persists metadata that causes every subsequent signing attempt on the honest client to fail permanently.
- **Co-Signer CPU/Crash Disruption (§4.3):** A single unauthenticated 65,536-bit setup payload forces multi-minute modular exponentiation on the honest client before any ZKP runs; trailing bytes or oversized ciphertexts abort assert-enabled builds.

## How to Verify
1. **Code Inspection:**
   - Trace `proof->ciphertext` through range_proofs.c:3398-3490 and confirm there is no `BN_cmp(tmp1, paillier->n2) < 0` check, then compare `2 * paillier_n_size` (`range_proofs.c:150`) with `BN_num_bytes(paillier.n2)` (`bam_well_formed_proof.cpp:186, 217`).
   - Trace `setup.paillier_commitment_pub` in bam_ecdsa_cosigner_client.cpp:172-189 into paillier_commitment.c:539-599.
2. **Defensive Regression Tests (Catch2):**
   - Test `paillier_commitment_exponent_zkpok_verify` with a ciphertext `C >= N^2` (specifically a 768-byte $C + kN^2$ under a 3066-bit $N$ where `BN_num_bytes(N^2) == 767`) and assert that verification rejects it (currently returns `ZKP_SUCCESS`).
   - Test `bam_ecdsa_cosigner_client::verify_setup_proof` with a >3072-bit serialized `paillier_commitment_pub` and with a 1-byte trailing suffix; assert immediate rejection before modular exponentiation and without triggering `assert()`.

## Recommended Remediation
- In `paillier_commitment_exponent_zkpok_verify` (and `range_proof_exponent_zkpok_verify` / `range_proof_diffie_hellman_zkpok_verify`), reject any ciphertext where `proof->ciphertext_len > BN_num_bytes(paillier->n2)` or `BN_cmp(tmp1, paillier->n2) >= 0`.
- Replace `assert(buffer_len == needed_len); if (buffer_len < needed_len)` in `paillier_commitment.c:539-543` with `if (buffer_len != needed_len) goto cleanup;`.
- In `bam_ecdsa_cosigner_client::verify_setup_proof`, verify `setup.paillier_commitment_pub.size() == sizeof(uint32_t) + 3 * (PAILLIER_COMMITMENT_BITSIZE / 8)` *before* deserializing, enforce `paillier_public_key_size == PAILLIER_COMMITMENT_BITSIZE`, and bound `server_message.encrypted_server_share.size()` before ZKP verification.
