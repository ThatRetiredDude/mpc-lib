# Thread-Safety Data Race & `BN_MONT_CTX` Memory Leak on Unsynchronized Lazy `ring_pedersen_init_mont`

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Unsynchronized lazy `pub->mont` allocation and initialization: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/ring_pedersen.c#L21-L41
- Const-casting callers (with unchecked allocation failure at `L897, L1007`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/ring_pedersen.c#L897 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/ring_pedersen.c#L1007
- Concurrent signing call sites on shared `std::shared_ptr<ring_pedersen_private_t>`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L1269 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L1356
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. `ring_pedersen_init_mont` (`ring_pedersen.c:21-35`) performs:
   ```c
   if (!pub->mont) {
       pub->mont = BN_MONT_CTX_new();
       if (pub->mont) {
           if (!BN_MONT_CTX_set(pub->mont, pub->n, ctx)) { ... }
       }
   }
   ```
   It publishes the non-NULL pointer `pub->mont` *before* `BN_MONT_CTX_set` populates it.
2. In CMP ECDSA (`auxiliary_keys::ring_pedersen`), a single `std::shared_ptr<ring_pedersen_private_t>` is shared across concurrent signing threads for the same key. On the first concurrent signing runs after key generation or deserialization (`pub->mont == NULL`):
   - Thread A allocates `pub->mont = BN_MONT_CTX_new()` and enters `BN_MONT_CTX_set`.
   - Thread B observes `pub->mont != NULL`, skips initialization, and immediately passes the uninitialized `BN_MONT_CTX` into `BN_mod_exp_mont` / `BN_mod_exp2_mont`—causing verification failure or a crash.
   - Alternatively, both Thread A and Thread B observe `NULL`, allocate two `BN_MONT_CTX` objects, and overwrite `pub->mont`, permanently leaking one `BN_MONT_CTX`.
3. Callers at `ring_pedersen.c:897` and `L1007` also ignore allocation failure (`pub->mont` remaining `NULL`). By contrast, `damgard_fujisaki.c` and `paillier_commitment.c` eagerly initialize `mont` at key creation/deserialization.

## Impact
Data race leading to sporadic verification failures, crashes, or `BN_MONT_CTX` memory leaks in multithreaded co-signer deployments sharing `const` Ring-Pedersen key objects (`SECURITY-MODEL.md` §4.3, §4.4, §5.4).

## How to Verify
1. **Code Inspection:** Inspect ring_pedersen.c:21-35 and mta.cpp:1269, 1356. Contrast with damgard_fujisaki.c:750, 937.
2. **Dynamic Verification (TSan):** Build with `-fsanitize=thread` and run concurrent signing threads sharing a freshly deserialized `ring_pedersen_private_t` (mirroring the multithreaded tests in `ecdsa_online_test.cpp` / `ecdsa_offline_test.cpp` without pre-warming `mont`). ThreadSanitizer immediately reports a data race on `pub->mont`.

## Recommended Remediation
Eagerly initialize `pub->mont` inside `ring_pedersen_generate_key_pair`, `ring_pedersen_public_deserialize`, and `ring_pedersen_private_deserialize` (matching `damgard_fujisaki.c`), making `ring_pedersen_public_t` / `ring_pedersen_private_t` strictly immutable after construction, and remove the const-casting lazy initializer.
