# `offline_mta_verify` Persists Unverified `data.chi` Before Batch ZKP Verification, Chained with Unvalidated `ecdsa_offline_signature`

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Primary vulnerable persistence ordering: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L218-L239
- Missing stage check in `store_presigning_data`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L241-L288
- Unverified decryption into `data.chi`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_signing_service.cpp#L194-L206
- Missing final signature verification in `ecdsa_offline_signature`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L426-L483
- Contrast (correct ordering in online signing): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L308-L317
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
This advisory chains three interacting defects across the CMP offline ECDSA preprocessing and signing pipeline:

1. **Premature Persistence of Unverified `data.chi` (`cmp_ecdsa_offline_signing_service.cpp:222-236`):**
   - For batches with `metadata.count >= batch_response_verifier::MIN_BATCH_SIZE` (`6`, defined in `mta.h:135`), `mta::new_response_verifier` selects `batch_response_verifier`.
   - Inside the per-block loop (`L222-L229`), `verify_block_and_get_delta` calls `verifiers.at(it->first)->process(...)` on `k_gamma_mta` and `k_x_mta`. In `batch_response_verifier`, `process()` checks only `z1`/`z2` byte lengths, $g^{z_1} = B_x X^e$, and ciphertext coprimality; both Paillier verification equations and both Ring-Pedersen range-proof checks are **deferred** until `verify()` at `L235`.
   - Immediately after `process()`, `cmp_ecdsa_signing_service.cpp:202-203` decrypts the unverified `x_mta.message` via `mta::decrypt_mta_response` and accumulates it into `data.chi`.
   - Line 228 then immediately commits the mutated `data` (containing the unverified `data.chi`, valid `data.delta`, `data.GAMMA`, and cleared `mta_request`) to `_preprocessing_persistency.store_preprocessing_data(...)` for every block `0..count-1` **before** `verifiers.at(it->first)->verify()` runs at `L235`.
   - By contrast, `cmp_ecdsa_online_signing_service::mta_verify` (`L309-L316`) correctly waits until all `verifiers.at(it->first)->verify()` calls succeed before calling `_signing_persistency.update_cmp_signing_data(txid, metadata)`.
2. **No Rollback, Session Deletion, or Verified-Stage Guard (`cmp_ecdsa_offline_signing_service.cpp:235, 241-288`):**
   - When `verify()` throws `cosigner_exception::INVALID_PARAMETERS` at `L235`, the poisoned `ecdsa_preprocessing_data` rows remain persisted in `_preprocessing_persistency` (consistent with the normative mock in `test/cosigner/ecdsa_offline_test.cpp:121-125`), and `delete_preprocessing_data(request_id)` is never called.
   - `store_presigning_data` (`L241-L288`) has no stage check confirming `offline_mta_verify` completed cleanly and skips `my_id` (`if (*i == my_id) continue;`). Because `calc_R` verifies only `diffie_hellman_log_zkp` and $g^\delta = \Delta$ (never `k_x_mta` or `data.chi`), invoking `store_presigning_data` succeeds and permanently stores `{data.k, data.chi_poisoned, R}` into the presignature pool (`store_preprocessed_data`).
3. **Unchecked Offline Signature Finalization (`cmp_ecdsa_offline_signing_service.cpp:426-483`):**
   - When poisoned presignatures are later consumed by `ecdsa_sign` and combined in `ecdsa_offline_signature`, `ecdsa_offline_signature` performs no signer-set count/membership validation, no `r != 0` / `s != 0` check, and no `GFp_curve_algebra_verify_signature` check, returning `SUCCESS` with corrupted signatures.

## Impact
- **Cryptographic Proof Bypass & Nonce Leakage (`SECURITY-MODEL.md` §4.2, §1.2.1):** Bypassing the Paillier + Ring-Pedersen range proofs on `k_x_mta` re-exposes the Paillier modular-wraparound attack that MtA range proofs exist to prevent. An out-of-range scalar multiple of the honest party's ciphertext $C_i$ induces a wraparound term $t \cdot N_i \bmod q$ in `data.chi` whose value $t = \lfloor M \cdot k_i / N_i \rfloor$ depends directly on the leading bits of the honest party's secret nonce $k_i$ when a poisoned slot is later used to sign.
- **Persistent Presignature Pool Corruption (§1.2.4):** All `count` slots in the batch are permanently committed with corrupted `chi`, causing subsequent offline signing runs to complete with invalid ECDSA signatures.
- **Precondition (§4.6):** Triggering `store_presigning_data` after `offline_mta_verify` throws requires an orchestrator or RPC handler that does not automatically delete/quarantine `request_id` on an exception from `offline_mta_verify`. The library itself neither rolls back nor enforces a round-progression state machine.

## How to Verify

You do **not** need a cryptography background or a compiler to confirm this bug. You can verify the core flaw in under two minutes right in your web browser by comparing two functions written by the Fireblocks team side-by-side.

### Plain-English Analogy
Think of a bank clerk verifying a batch of 10 checks before moving them into permanent storage:
- **Online Signing (Correct):** The clerk verifies all 10 checks first, and **only after verification passes** saves the updated state to storage.
- **Offline Signing (Buggy):** Inside the loop, the clerk **saves each unverified check to storage first**, and only runs the verification check **after the loop finishes**. When verification fails and throws an error, the clerk never deletes the bad data that was just saved. The next step (`store_presigning_data`) has no "was this verified?" check, so it reads that unverified data right back out of storage and promotes it into the permanent signing pool.

---

### Part 1: 2-Minute Browser Verification (No Code Execution Needed)

1. **First, see how the library does it *correctly* in Online ECDSA:**
   - Open [cmp_ecdsa_online_signing_service.cpp lines 308–317](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_online_signing_service.cpp#L308-L317).
   - Notice the exact order of operations:
     ```cpp
     // 1. FIRST: finish proof verification for every peer
     for (auto it = mta_responses.begin(); it != mta_responses.end(); ++it)
     {
         if (it->first == my_id) continue;
         verifiers.at(it->first)->verify();   // <-- throws here if ANY proof is fake
     }

     // 2. SECOND: ONLY reached if verify() succeeded
     _signing_persistency.update_cmp_signing_data(txid, metadata);
     ```
   - **Check:** If `verify()` fails, `update_cmp_signing_data` is **never called**. Bad data is never saved.

2. **Now compare that directly against Offline ECDSA (the bug):**
   - Open [cmp_ecdsa_offline_signing_service.cpp lines 222–236](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L222-L236).
   - Look at lines 228 and 235—the order is **backwards**:
     ```cpp
     for (size_t i = 0; i < metadata.count; i++)
     {
         ecdsa_preprocessing_data data;
         _preprocessing_persistency.load_preprocessing_data(request_id, metadata.start_index + i, data);
         cmp_mta_deltas delta = verify_block_and_get_delta(..., verifiers);
         deltas.push_back(std::move(delta));
         // BUG: Saves modified `data` (with unverified `data.chi`) BEFORE verify() runs!
         _preprocessing_persistency.store_preprocessing_data(request_id, metadata.start_index + i, data);
     }

     // Verification only happens HERE, AFTER everything was already written to storage!
     for (auto it = mta_responses.begin(); it != mta_responses.end(); ++it)
     {
         if (it->first == my_id) continue;
         verifiers.at(it->first)->verify();
     }
     ```
   - **Check:** Notice there is no `try/catch` rollback and no call to `delete_preprocessing_data(request_id)` if `verify()` throws on line 235.

3. **Confirm that `verify_block_and_get_delta` really defers verification for batches of 6+:**
   - Open [mta.h lines 135 & 168–171](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.h#L135): when `count >= 6` (`MIN_BATCH_SIZE`), `new_response_verifier` creates a `batch_response_verifier`, which accumulates checks during `process()` and only enforces them in `verify()`.
   - Open [cmp_ecdsa_signing_service.cpp lines 201–203](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_signing_service.cpp#L201-L203): immediately after `process()` (before `verify()`), `mta::decrypt_mta_response` decrypts the unverified peer message and adds it straight into `data.chi`.

4. **Confirm the next step (`store_presigning_data`) blindly trusts the saved unverified data:**
   - Open [cmp_ecdsa_offline_signing_service.cpp lines 241–284](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L241-L284).
   - Scan lines 244–282: there is **no check** that `offline_mta_verify` succeeded (no "verified" flag on `metadata`), line 257 skips `my_id`, line 276 loads the poisoned `data` saved in Step 2, and line 281 permanently commits `{data.k, data.chi, R}` into `store_preprocessed_data`.

5. **Confirm the final signing combiner does not catch corrupted signatures either:**
   - Open [cmp_ecdsa_offline_signing_service.cpp lines 426–483](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp#L426-L483). Notice there is no call to `GFp_curve_algebra_verify_signature` anywhere in `ecdsa_offline_signature` (compare with online signing's `get_cmp_signature`, which does verify every final signature).

---

### Part 2: 10-Second Terminal `grep` Check (No Build Required)

If you have the repo cloned locally (`git clone https://github.com/fireblocks/mpc-lib && cd mpc-lib`), run this single command to see the inverted persistence order side-by-side:

```sh
grep -n -E "store_preprocessing_data|update_cmp_signing_data|->verify\(\)|delete_preprocessing_data" \
  src/common/cosigner/cmp_ecdsa_online_signing_service.cpp \
  src/common/cosigner/cmp_ecdsa_offline_signing_service.cpp
```

**What to look for in the output:**
- In `cmp_ecdsa_online_signing_service.cpp`: `verifiers.at(it->first)->verify()` (line **313**) runs **before** `update_cmp_signing_data` (line **316**).
- In `cmp_ecdsa_offline_signing_service.cpp`: `store_preprocessing_data` (line **228**) runs **before** `verifiers.at(it->first)->verify()` (line **235**), and `delete_preprocessing_data` is only called on success in `store_presigning_data` (line **284**)—never on failure inside `offline_mta_verify`.

---

### Part 3: Runnable Regression Test + Log `grep` (Using the Repo's Own Catch2 Suite)

To verify the broken state machine live with a clear PASS/FAIL log check:

1. **Append this defensive QA test to the end of `test/cosigner/ecdsa_offline_test.cpp`:**

   ```cpp
   TEST_CASE("h1_offline_mta_verify_must_not_persist_unverified_session") {
       uuid_t uid;
       char keyid[37] = {0}, request[37] = {0};
       uuid_generate_random(uid); uuid_unparse(uid, keyid);
       uuid_generate_random(uid); uuid_unparse(uid, request);

       elliptic_curve256_point_t pubkey;
       players_setup_info players;
       players[1]; players[2];
       create_secret(players, ECDSA_SECP256K1, keyid, pubkey, fireblocks::common::cosigner::MPC_PROTOCOL_VERSION);

       std::map<uint64_t, std::unique_ptr<offline_siging_info>> services;
       for (auto& kv : players)
           services.emplace(kv.first, std::make_unique<offline_siging_info>(kv.first, kv.second));

       const uint32_t count = 6; // >= batch_response_verifier::MIN_BATCH_SIZE (6)
       const std::set<uint64_t> players_ids = {1, 2};

       // Round 1 & Round 2 (normal preprocessing)
       std::map<uint64_t, std::vector<cmp_mta_request>> mta_requests;
       for (auto& kv : services)
           REQUIRE_NOTHROW(kv.second->signing_service.start_ecdsa_signature_preprocessing(
               TENANT_ID, keyid, request, 0, count, count, players_ids, mta_requests[kv.first]));

       std::map<uint64_t, cmp_mta_responses> mta_responses;
       for (auto& kv : services)
           REQUIRE_NOTHROW(kv.second->signing_service.offline_mta_response(
               request, mta_requests, fireblocks::common::cosigner::MPC_PROTOCOL_VERSION, mta_responses[kv.first]));

       // Round 3 for player 2 (honest, produces valid deltas[2])
       std::map<uint64_t, std::vector<cmp_mta_deltas>> deltas;
       auto responses_for_p2 = mta_responses;
       REQUIRE_NOTHROW(services[2]->signing_service.offline_mta_verify(request, responses_for_p2, deltas[2]));

       // Round 3 for player 1 with 1 corrupted trailing bit in peer 2's k_x_mta proof
       auto corrupted_for_p1 = mta_responses;
       corrupted_for_p1[2].response[0].k_x_mta[1].proof.back() ^= 0x01;
       REQUIRE_THROWS_AS(
           services[1]->signing_service.offline_mta_verify(request, corrupted_for_p1, deltas[1]),
           cosigner_exception);

       // Defensive invariant: a failed offline_mta_verify MUST NOT allow store_presigning_data to succeed
       std::string finalized_key_id;
       REQUIRE_THROWS_AS(
           services[1]->signing_service.store_presigning_data(request, deltas, finalized_key_id),
           cosigner_exception);
   }
   ```

2. **Build and run just this test, grepping the logs:**

   ```sh
   cmake -S . -B build && cmake --build build --target cosigner_test -j
   ./build/test/cosigner/cosigner_test "h1_offline_mta_verify_must_not_persist_unverified_session" 2>&1 \
     | grep -E "Failed to verify|Done preprocessing request|FAILED|All tests passed"
   ```

3. **How to read the `grep` output:**
   - **On vulnerable commit `00ae08b7` (Bug Confirmed):** You will see both the rejection log **and** the completion log back-to-back, followed by `FAILED`:
     ```text
     Failed to verify commitment ro^N == B for player 2
     Done preprocessing request <request-uuid>, for key <key-uuid>
       FAILED: REQUIRE_THROWS_AS( services[1]->signing_service.store_presigning_data(...) )
     ```
     That proves player 1 rejected the proof, yet still persisted unverified data and let `store_presigning_data` finalize the session.
   - **After applying the fix:** `Done preprocessing request` disappears and the test prints `All tests passed`.

## Recommended Remediation
- Accumulate updated `ecdsa_preprocessing_data` and `cmp_mta_deltas` in local temporary containers in `offline_mta_verify`; run `verifiers.at(it->first)->verify()` for all peers **first**; only write to `_preprocessing_persistency` and the output `deltas` parameter after all verifiers succeed.
- On verification failure, delete temporary preprocessing state via `_preprocessing_persistency.delete_preprocessing_data(request_id)`, and track an explicit `stage` field in `preprocessing_metadata` requiring `VERIFIED` status in `store_presigning_data`.
- Validate signer count/membership and `r != 0 && s != 0` in `ecdsa_offline_signature` (and ideally verify final signatures against derived public keys).
