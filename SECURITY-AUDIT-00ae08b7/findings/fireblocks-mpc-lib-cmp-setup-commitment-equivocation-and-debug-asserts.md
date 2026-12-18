# CMP Setup Commitment Equivocation (Release) & Peer-Triggerable `assert()` Aborts (Debug) via Undelimited Key Hashing and Trailing-Byte Deserializers

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Undelimited concatenation of `paillier_public_key` and `ring_pedersen_public_key`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L858-L865
- `paillier_public_key_deserialize` trailing-byte `assert`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/paillier/paillier.c#L407-L417
- `ring_pedersen_public_deserialize` trailing-byte `assert`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/ring_pedersen.c#L366-L373
- Related untrusted-input `assert()`s in ZKP verifiers: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/range_proofs.c#L2229-L2243 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/paillier/paillier_zkp.c#L321
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Undelimited Commitment Framing (`cmp_setup_service.cpp:863-864`):**
   - `create_setup_commitment` hashes two consecutive peer-controlled variable-length byte vectors (`paillier_public_key` immediately followed by `ring_pedersen_public_key`) via raw `SHA256_Update` (`commitments.c:70, 110`) without length prefixes or domain separators.
2. **Deserializers Silently Ignore Trailing Bytes in Release Builds (`paillier.c:407-417`, `ring_pedersen.c:366-373`):**
   - `paillier_public_key_deserialize` checks `if (len > buffer_len) goto cleanup;` and enforces exact length only via `assert(len == buffer_len);` (`L417`).
   - `ring_pedersen_public_deserialize` similarly enforces exact length only via `assert(buffer_len == len);` (`L372`). (Contrast with `damgard_fujisaki.c:745`, which properly rejects `bytes_consumed != buffer_len` at runtime.)
3. **Round-1 Commitment Equivocation (Release) & `SIGABRT` (Debug):**
   - **Release (`-DNDEBUG`):** A malicious peer commits in Round 1 to `P || R_1 || R_2 || ... || R_k` (one Paillier key `P` followed by $k$ valid Ring-Pedersen keys). In Round 2—*after* seeing all honest parties' decommitments—the peer can choose any $R_j$ (or even send different $R_j$ to different honest co-signers in $n \ge 3$ setups while keeping `ack` identical) by setting `paillier_public_key = P || R_1 || ... || R_{j-1}` and `ring_pedersen_public_key = R_j || ... || R_k`. The commitment hash matches identically, `paillier_public_key_deserialize` parses `P`, and `ring_pedersen_public_deserialize` parses `R_j`.
   - **Debug builds:** Appending any trailing byte to `paillier_public_key` or `ring_pedersen_public_key` triggers `SIGABRT`. Similarly, leading-zero-padded `d` in `range_proofs.c:2229-2243` and invalid lengths in `paillier_zkp.c:321, 666, 672` execute `assert()` on untrusted peer inputs prior to runtime error checks.

## Impact
- Breaks computational binding of the CMP setup Round-1 commitment in Release builds, enabling adaptive Ring-Pedersen key selection and cross-party equivocation despite matching `ack` hashes.
- Triggers `SIGABRT` on honest co-signers in assert-enabled builds from malformed peer inputs.

## How to Verify
1. **Code Inspection:** Inspect cmp_setup_service.cpp:863-864, paillier.c:407-417, and ring_pedersen.c:366-373 (and contrast with damgard_fujisaki.c:745).
2. **Defensive Regression Test (Catch2):**
   - In a Release (`-DNDEBUG`) test, construct `P` and two distinct Ring-Pedersen keys `R1`, `R2`. Verify that `create_setup_commitment(..., verify=true)` accepts both `(P, R1 || R2)` and `(P || R1, R2)` against the same commitment, and that `deserialize_auxiliary_keys` parses `(P, R1)` and `(P, R2)` respectively.
   - Verify that `paillier_public_key_deserialize` and `ring_pedersen_public_deserialize` reject inputs with trailing bytes in both Debug and Release builds after remediation.

## Recommended Remediation
- Replace `assert(len == buffer_len)` / `assert(buffer_len == len)` with runtime checks (`if (len != buffer_len) goto cleanup;` / return `NULL`) in `paillier_public_key_deserialize` and `ring_pedersen_public_deserialize`.
- Replace untrusted-input `assert()`s in `range_proofs.c:125-128, 2229-2243` and `paillier_zkp.c:321, 666, 672` with runtime validation.
- Include explicit length prefixes in `create_setup_commitment` (version-gated if wire compatibility is required).
