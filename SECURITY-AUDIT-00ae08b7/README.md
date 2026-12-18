# Security audit findings (`00ae08b7`)

Independent audit reports for [fireblocks/mpc-lib](https://github.com/fireblocks/mpc-lib) at commit [`00ae08b7f1bdbb887aedece384aca2f942aae432`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432).

Each linked document corresponds to one discrete finding (intended as one tracking item each). This pull request is filed because GitHub Issues are disabled on the upstream repository.

## Findings index

- [Missing Input, Membership, Dimension, and Authorization-Hook Validations Across Asymmetric EdDSA, `upgrade_key_to_cmp`, and BAM Server Keygen](./findings/fireblocks-mpc-lib-asymmetric-eddsa-and-setup-validation-gaps.md)
- [Malicious Client Deterministically Corrupts ECDSA Recovery ID (`signature.v`) on 100% of Completed BAM Signatures](./findings/fireblocks-mpc-lib-bam-ecdsa-deterministic-recovery-id-corruption.md)
- [BAM Client Setup & Keygen Validation Gaps (Missing Ciphertext Range `C < N^2`, Unbounded Server Key Size, and Trailing-Byte `assert`) Cause Permanent Signing Failure & Pre-ZKP CPU/Crash DoS](./findings/fireblocks-mpc-lib-bam-paillier-keysize-and-ciphertext-range-dos.md)
- [`cmp_setup_service::add_user` Accepts Single-Source Key Injection (`data.size() == 1`) and Point-at-Infinity `pubkey`](./findings/fireblocks-mpc-lib-cmp-add-user-single-source-and-infinity-bypass.md)
- [Out-of-Bounds Vector Read (`SIGSEGV`) & Unhandled `std::out_of_range` in CMP ECDSA `calc_R` and `mta_verify`](./findings/fireblocks-mpc-lib-cmp-ecdsa-calc-r-oob-vector-crash.md)
- [`cmp_offline_refresh_service::refresh_key` Tautological Validation Causes Permanent Key Corruption, Unhandled Crash, Stale `public_share`, and Threshold Key Destruction](./findings/fireblocks-mpc-lib-cmp-offline-refresh-key-corruption-and-crash.md)
- [Swapped Paillier Key-Size Header Checks in `deserialize_mta_range_zkp` + Unbounded CMP Setup Key Size Permanently Brick ECDSA Signing](./findings/fireblocks-mpc-lib-cmp-paillier-keysize-swap-permanent-dos.md)
- [CMP Setup Commitment Equivocation (Release) & Peer-Triggerable `assert()` Aborts (Debug) via Undelimited Key Hashing and Trailing-Byte Deserializers](./findings/fireblocks-mpc-lib-cmp-setup-commitment-equivocation-and-debug-asserts.md)
- [Out-of-Order `cmp_setup_service::generate_setup_proofs` Omits `players_info.size()` Validation & Retains `temp_data.k` (Conditional Schnorr Nonce Reuse)](./findings/fireblocks-mpc-lib-cmp-setup-out-of-order-schnorr-nonce-reuse.md)
- [C Crypto API Error-Handling, Buffer-Overflow, Integer-Wraparound, Status-Mismatch, and NULL-Dereference Bugs](./findings/fireblocks-mpc-lib-crypto-api-error-handling-and-null-derefs.md)
- [Damgård-Fujisaki Parameter ZKP Drops Dominant Soundness Bound (`Bound A`), Reducing BAM Client ZKP Soundness to $2^{-17}$](./findings/fireblocks-mpc-lib-damgard-fujisaki-zkp-repetition-undercount.md)
- [Release-Build `std::map::end()` Dereference (`SIGSEGV`) in `eddsa_online_signing_service::store_commitments` on Threshold Subsets Omitting `my_id`](./findings/fireblocks-mpc-lib-eddsa-online-threshold-end-iterator-crash.md)
- [FROST Protocol-Layer Validation Gaps (Identity-Point SEC1 Prefix Corruption via `[0] ^= 0x01`, Missing Client `has_public_key`, Missing Server `server_id` Check)](./findings/fireblocks-mpc-lib-frost-identity-point-and-missing-validations.md)
- [`alloca()` Inside Loop (Compiler-Dependent Stack Overflow) & Sattolo Permutation Bias in `generate_tough_prime`](./findings/fireblocks-mpc-lib-generate-tough-prime-alloca-loop-and-bias.md)
- [HD Derivation Bugs in `hd_derive.cpp` (Error Shadowing, Uninitialized `derived_pubkey`, and Silent Hardened-Path Bypass with `ZERO` Private Key)](./findings/fireblocks-mpc-lib-hd-derive-shadowing-and-hardened-bypass.md)
- [Heap Buffer Over-Read (`SIGSEGV`) & 75%-Unhashed `proof.A` in Legacy `generate_mta_range_zkp_seed` via Oversized Peer Ring-Pedersen Key and Version Downgrade](./findings/fireblocks-mpc-lib-mta-legacy-seed-heap-overread-and-version-downgrade.md)
- [`offline_mta_verify` Persists Unverified `data.chi` Before Batch ZKP Verification, Chained with Unvalidated `ecdsa_offline_signature`](./findings/fireblocks-mpc-lib-offline-mta-persists-unverified-chi-bypass.md)
- [50% Soundness Break on Negated Commitments in `ring_pedersen_verify_batch_commitments*` (and `batch_response_verifier::process_ring_pedersen`)](./findings/fireblocks-mpc-lib-ring-pedersen-batch-verify-negation-soundness.md)
- [Thread-Safety Data Race & `BN_MONT_CTX` Memory Leak on Unsynchronized Lazy `ring_pedersen_init_mont`](./findings/fireblocks-mpc-lib-ring-pedersen-lazy-mont-data-race.md)
- [Widespread Sensitive-Data Memory Persistency (Missing `OPENSSL_cleanse` / `BN_clear` on Key Shares, ZKP Nonces, CRT Factors, and Refresh Seeds)](./findings/fireblocks-mpc-lib-sensitive-data-memory-persistency.md)
- [Permanent `_timing_map` Memory Leaks on Cancelled and Error-Aborted Signing Sessions](./findings/fireblocks-mpc-lib-timing-map-unbounded-memory-leaks.md)
