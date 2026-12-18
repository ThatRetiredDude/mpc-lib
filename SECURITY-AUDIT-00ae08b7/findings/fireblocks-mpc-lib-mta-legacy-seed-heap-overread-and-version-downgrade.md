# Heap Buffer Over-Read (`SIGSEGV`) & 75%-Unhashed `proof.A` in Legacy `generate_mta_range_zkp_seed` via Oversized Peer Ring-Pedersen Key and Version Downgrade

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Heap buffer over-read / length typo in `generate_mta_range_zkp_seed`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L128-L130
- Missing upper bound on peer Ring-Pedersen key size in CMP setup: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L801-L812
- Missing minimum protocol-version enforcement in CMP online & offline signing: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L148-L154 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L98-L104
- Additional downgrade effect (disabling `MPC_RAND_R_VERSION` presignature re-randomization): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L357
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
This advisory chains three interacting defects across CMP setup and ECDSA signing:

1. **Unbounded Peer Ring-Pedersen Modulus Persisted in Setup (`cmp_setup_service.cpp:807-811`):**
   - `deserialize_auxiliary_keys` rejects only `ring_pedersen_public_size < RING_PEDERSEN_KEY_SIZE` (1024 bits), enforcing **no upper bound**. A malicious peer can submit a valid 2048-bit Paillier key (`n^2` = 512 bytes) alongside a valid oversized Ring-Pedersen key (e.g., 8192+ bits, `>= 1024` bytes), which passes `ring_pedersen_parameters_zkp_verify` and is permanently stored in the honest party's `cmp_key_metadata`.
2. **No Minimum Protocol-Version Floor (`cmp_ecdsa_online_signing_service.cpp:148`, `cmp_ecdsa_offline_signing_service.cpp:98`):**
   - Both `mta_response` and `offline_mta_response` check only `version > MPC_PROTOCOL_VERSION` with **no lower bound** (and `version` is not committed in `ack`/AAD). Passing `version < MPC_EXTENDED_MTA` (11) routes the honest prover through the legacy `generate_mta_range_zkp_seed` function (`mta.cpp:558`). (In offline signing, passing `protocol_version < MPC_RAND_R_VERSION` at `L357` also silently disables presignature re-randomization.)
3. **Out-of-Bounds Heap Read & 75%-Unhashed `proof.A` (`mta.cpp:128-130`):**
   ```cpp
   std::vector<uint8_t> n(BN_num_bytes(proof.A));
   BN_bn2bin(proof.A, n.data());
   SHA256_Update(&ctx, n.data(), BN_num_bytes(proof.S));
   ```
   - `n` is allocated to `BN_num_bytes(proof.A)` ($\le 512$ bytes for a 2048-bit Paillier key), while `SHA256_Update` reads `BN_num_bytes(proof.S)` bytes ($\approx \text{bytes}(\text{ring\_pedersen}\to n)$).
   - Whenever the peer's persisted `ring_pedersen->n` is larger than `2 * paillier->n`, `SHA256_Update` reads `BN_num_bytes(proof.S) - BN_num_bytes(proof.A)` bytes **past the end of heap vector `n`**—incorporating out-of-bounds heap memory into the Fiat-Shamir seed or crashing (`SIGSEGV`) upon crossing an unmapped page boundary.
   - Even with standard key sizes (1024-bit Ring-Pedersen / 128 bytes, 2048-bit Paillier / `proof.A` 512 bytes), `SHA256_Update` hashes only the first ~128 bytes of `proof.A`, leaving the lower ~384 bytes (75%) of `proof.A` completely omitted from the Fiat-Shamir challenge `e`.

## Impact
- **Persistent Co-Signer Crash / Memory Safety Violation (`SECURITY-MODEL.md` §4.3, §5.3):** Because the oversized peer Ring-Pedersen modulus is permanently stored during keygen, any legacy-version signing session against that key triggers an out-of-bounds heap read (and deterministic `SIGSEGV` for sufficiently large moduli) on x86_64/aarch64.
- **Broken Legacy Fiat-Shamir Binding (§4.2):** Leaving ~75% of `proof.A` unhashed weakens Fiat-Shamir transcript integrity in legacy mode, and missing version floors allow silent downgrade of both `MPC_EXTENDED_MTA` and `MPC_RAND_R_VERSION`.

## How to Verify
1. **Code Inspection:** Inspect mta.cpp:128-130 directly: `n` is sized to `BN_num_bytes(proof.A)` while `SHA256_Update` reads `BN_num_bytes(proof.S)` bytes from `n.data()`. Compare with mta.cpp:171-172 in `generate_mta_range_zkp_extended_seed`, which correctly hashes `2 * paillier_pub_n_size` bytes for `proof.A`.
2. **Defensive Regression Test (Catch2 + ASan):**
   - Build the test suite with `-DCMAKE_CXX_FLAGS="-fsanitize=address"` and invoke `mta::response` / `mta_response` with `version = MPC_EXTENDED_MTA - 1` using a peer `ring_pedersen_public_t` whose bit length exceeds `2 * PAILLIER_KEY_SIZE` (e.g., 4608 bits against a 2048-bit Paillier key). ASan immediately flags a `heap-buffer-overflow` read at `mta.cpp:130`.
   - Also verify that `cmp_setup_service::deserialize_auxiliary_keys` accepts arbitrarily large Ring-Pedersen keys without an upper bound.

## Recommended Remediation
- Enforce strict upper bounds on peer Paillier and Ring-Pedersen key bit sizes in `cmp_setup_service::deserialize_auxiliary_keys` (e.g., exact expected key sizes or `ring_pedersen_public_size <= PAILLIER_KEY_SIZE`).
- Enforce a minimum supported protocol version (`version >= MPC_EXTENDED_MTA`, and `>= MPC_RAND_R_VERSION` in offline signing) where legacy compatibility is no longer required, and bind `version` into `ack`/AAD.
- In `mta.cpp:128-130`, reject if `BN_num_bytes(proof.S) > n.size()` (or fix to `BN_num_bytes(proof.A)` when retiring legacy wire compatibility).
