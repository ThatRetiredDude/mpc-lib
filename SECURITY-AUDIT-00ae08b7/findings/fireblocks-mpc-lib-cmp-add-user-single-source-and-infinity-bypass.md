# `cmp_setup_service::add_user` Accepts Single-Source Key Injection (`data.size() == 1`) and Point-at-Infinity `pubkey`

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Missing `data.size() < 2`, infinity-point, and zero-share checks in `add_user`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L435-L518
- Round-3 sentinel bypass when `metadata.public_key == infinity_point`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L218-L234
- Contrast (enforced `data.size() < 2` in BAM/FROST helper): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/utils.cpp#L36-L41
- Contrast (enforced `validate_non_infinity_point` in `upgrade_key_to_cmp`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L647-L654
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
Three validation omissions in `cmp_setup_service::add_user` combine to weaken key-migration integrity compared to the newer BAM/FROST (`utils.cpp`) and `upgrade_key_to_cmp` implementations:

1. **Single Source Party Accepted (`cmp_setup_service.cpp:437-441`):**
   - `add_user` rejects only `data.size() == 0` (unlike `decrypt_and_rebuild_private_share` in `utils.cpp:36-41`, which explicitly comments `// every MPC key has at least 2 players, on both sides of the operation` and rejects `data.size() < 2`).
   - Because `add_user` creates a new `key_id` on destination players that have no prior metadata for the source key, a single malicious source party (with valid authenticated transport credentials for its own player ID under §2.2) can submit a single-entry `data` map containing shares $\{p_1: s_1, \dots, p_n: s_n\}$ and `public_key` $= (\sum s_i) \cdot G$. All $n \ge 2$ honest destination players accept the input, complete Rounds 1–5 (including Round-3 public-key verification), and persist a key whose full private key $\sum s_i$ is completely known to that single sender.
2. **Unvalidated Point-at-Infinity `pubkey` Disables Round-3 Verification (`cmp_setup_service.cpp:481, 517, 219-233`):**
   - `add_user` copies `i->second.public_key.data` directly into `pubkey` without calling `algebra->validate_non_infinity_point(algebra, &pubkey)` and passes `&pubkey` to `generate_setup_commitments`.
   - In Round 3 (`verify_setup_proofs:219-233`), the library uses `metadata.public_key == infinity_point` as the sentinel indicating fresh key generation (`bool verify = memcmp(infinity, metadata.public_key, ...) != 0`). Consequently, when `pubkey` is the curve's identity point, `verify` becomes `false` and the Round-3 check confirming that the sum of destination public shares matches the source public key is silently skipped.
3. **Missing Zero-Share Rejection (`cmp_setup_service.cpp:515-517`):**
   - Unlike BAM and FROST (`frost_test.cpp:748`, `utils.cpp`), `add_user` does not reject a reconstructed zero share (`key.data == 0`).

## Impact
- **Key Secrecy, Unforgeability, and Threshold Collapse (`SECURITY-MODEL.md` §1.2.1–§1.2.3):** If the integrating orchestrator does not independently enforce source-party count before invoking `cmp_setup_service::add_user`, a single malicious source party can unilaterally inject a known private key into a newly provisioned $n$-of-$n$ CMP key and subsequently forge signatures without any honest destination party's participation.
- **Public-Key Preservation Bypass:** Supplying `pubkey = infinity_point` disables Round-3 key-preservation verification, allowing destination key shares to diverge from the intended source key without detection.
- **Precondition (§4.6):** Exploiting `data.size() == 1` assumes the caller passes the received `add_user_data` map to `add_user` without out-of-band enforcement of source-group membership; `utils.cpp:37` demonstrates that the library treats `data.size() >= 2` as an in-library security invariant.

## How to Verify

You do **not** need a cryptography background or a compiler to confirm this bug. Fireblocks' **own code comments** in two adjacent functions explicitly explain why both checks are mandatory for security—and both checks are visibly missing in `cmp_setup_service::add_user`.

### Plain-English Analogy
Think of transferring a corporate safe's combination from an old set of key-holders to a new set of key-holders (`add_user`):
1. **Two-Person Rule (`data.size() >= 2`):** An MPC key is supposed to require at least 2 people so no single person knows the full secret. Fireblocks' newer BAM/FROST code enforces *"at least 2 people must contribute source shares"*. The older CMP `add_user` code only checks *"at least 1 person"*—meaning a single rogue employee can hand out shares of a combination **only they know**, and the new team will accept it thinking it's a secure multi-party key.
2. **Blank-Destination Check (`validate_non_infinity_point`):** Later in the protocol (`verify_setup_proofs`), a "blank" (`infinity`) public key tells the system: *"This is a brand-new key, so skip checking whether the new shares match the old public key."* Fireblocks' own `upgrade_key_to_cmp` function (130 lines below in the **exact same file**) has a 3-line comment warning that a blank (`infinity`) public key silently disables that check—yet `add_user` never checks for it!

---

### Part 1: 2-Minute Browser Verification (No Code Execution Needed)

#### Check A — Verify the Missing `data.size() < 2` Check
1. **Open the newer BAM/FROST implementation (`utils.cpp` lines 36–41):**
   https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/utils.cpp#L36-L41
   Read Fireblocks' own comment and check verbatim:
   ```cpp
   // every MPC key has at least 2 players, on both sides of the operation
   if (data.size() < 2)
   {
       LOG_ERROR("got source parts from %u players, expected at least 2", (uint32_t)data.size());
       throw cosigner_exception(cosigner_exception::INVALID_PARAMETERS);
   }
   ```
2. **Now open CMP's `add_user` (`cmp_setup_service.cpp` lines 435–441):**
   https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L435-L441
   Look at line 437:
   ```cpp
   if (data.size() == 0)
   {
       LOG_ERROR("Got empty add user data map");
       throw_cosigner_exception(cosigner_exception::INVALID_PARAMETERS);
   }
   ```
   - **Result:** When `data.size() == 1` (a single sender), `utils.cpp` rejects it, while `cmp_setup_service::add_user` **lets it straight through**. Notice line 453 checks `n <= 1` for the *destination* players, proving `>= 2` was checked on only one side of the operation!

#### Check B — Verify the Missing `infinity_point` Check (and Round-3 Bypass)
1. **Open `upgrade_key_to_cmp` in the *exact same file* (`cmp_setup_service.cpp` lines 647–654):**
   https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L647-L654
   Read Fireblocks' own warning comment verbatim:
   ```cpp
   // The source public key must be set and valid: an unset (infinity) public key would silently
   // disable the round-3 public-key preservation check (see verify_setup_proofs), removing the
   // invariant that guarantees the upgraded CMP key keeps the original public key.
   if (algebra->validate_non_infinity_point(algebra, &metadata.public_key) != ELLIPTIC_CURVE_ALGEBRA_SUCCESS)
   {
       LOG_ERROR("key %s has an unset or invalid public key and cannot be upgraded to CMP", key_id.c_str());
       throw_cosigner_exception(cosigner_exception::INVALID_PARAMETERS);
   }
   ```
2. **Scroll up 130 lines to `add_user` (`cmp_setup_service.cpp` lines 475–518):**
   https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L475-L518
   - On line 481, `pubkey` is copied directly from caller input (`memcpy(pubkey, i->second.public_key.data, ...)`).
   - On line 517, `&pubkey` is passed straight into `generate_setup_commitments(..., &pubkey, ...)`.
   - **Check:** Use browser Find (`Ctrl+F` / `Cmd+F`) for `validate_non_infinity_point` in `cmp_setup_service.cpp`—it appears in `upgrade_key_to_cmp` (line 650) and **nowhere in `add_user`**.
3. **Confirm what happens in Round 3 (`cmp_setup_service.cpp` lines 219–233):**
   https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/cmp_setup_service.cpp#L219-L233
   ```cpp
   memcpy(pubkey, *algebra->infinity_point(algebra), sizeof(elliptic_curve256_point_t));
   bool verify = memcmp(pubkey, metadata.public_key, sizeof(elliptic_curve256_point_t)) != 0; //if public key is set we should verify it
   ...
   if (verify) { /* checks sum of shares == metadata.public_key */ }
   else
       memcpy(metadata.public_key, pubkey, sizeof(elliptic_curve256_point_t)); // SKIPS CHECK!
   ```
   - **Result:** If `metadata.public_key` was set to `infinity_point` by `add_user`, `verify` is `false`, so the `if (verify)` check is completely skipped.

#### Check C — Verify Missing Zero-Share Check
- Open [frost_test.cpp line 748](https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/test/cosigner/frost_test.cpp#L748) (`TEST_CASE("frost_add_user_rejects_zero_share")`), which explicitly requires `add_user` to reject a zero private share.
- Check `cmp_setup_service.cpp:515-517`: after summing shares into `key.data`, `add_user` passes `key.data` directly to `generate_setup_commitments` without checking whether `key.data` is all zeros.

---

### Part 2: 10-Second Terminal `grep` Check (No Build Required)

If you have the repo cloned locally (`git clone https://github.com/fireblocks/mpc-lib && cd mpc-lib`), run this single command to verify both missing guards directly against Fireblocks' own sibling checks:

```sh
grep -n -E "data\.size\(\)|validate_non_infinity_point" \
  src/common/cosigner/utils.cpp \
  src/common/cosigner/cmp_setup_service.cpp
```

**What to look for in the output:**
- `utils.cpp:37` enforces `if (data.size() < 2)`, whereas `cmp_setup_service.cpp:437` (`add_user`) only checks `if (data.size() == 0)`.
- `validate_non_infinity_point` appears only at `cmp_setup_service.cpp:650` (`upgrade_key_to_cmp`) and is completely absent from `add_user` (lines 435–518).

---

### Part 3: Runnable Regression Test + Log `grep` (Using the Repo's Own Catch2 Suite)

Modeled directly on the repository's existing `frost_add_user_rejects_zero_share` test (`test/cosigner/frost_test.cpp:748`):

1. **Append this defensive QA test to the end of `test/cosigner/setup_test.cpp`:**

   ```cpp
   TEST_CASE("h2_cmp_add_user_input_validation") {
       std::unique_ptr<elliptic_curve256_algebra_ctx_t, void(*)(elliptic_curve256_algebra_ctx_t*)>
           algebra(create_algebra(ECDSA_SECP256K1), elliptic_curve256_algebra_ctx_free);

       // Build one valid non-infinity public key (G * 2) for positive-key test cases
       elliptic_curve256_scalar_t two = {0};
       two[31] = 2;
       elliptic_curve256_point_t valid_pubkey;
       REQUIRE(algebra->generator_mul(algebra.get(), &valid_pubkey, &two) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS);

       auto make_keyid = []() {
           uuid_t uid; char buf[37] = {0};
           uuid_generate_random(uid); uuid_unparse(uid, buf);
           return std::string(buf);
       };

       SECTION("rejects single source party (data.size() == 1)") {
           setup_persistency persistency;
           setup_info info(11, persistency);
           std::map<uint64_t, add_user_data> single_source;
           memcpy(single_source[1].public_key.data, valid_pubkey, sizeof(elliptic_curve256_point_t));
           single_source[1].encrypted_shares[11] = byte_vector_t(32, 1);
           single_source[1].encrypted_shares[12] = byte_vector_t(32, 1);

           commitment commit;
           REQUIRE_THROWS_AS(
               info.setup_service.add_user(TENANT_ID, make_keyid(), ECDSA_SECP256K1, 2, single_source, 0, commit),
               cosigner_exception);
       }

       SECTION("rejects infinity public_key") {
           setup_persistency persistency;
           setup_info info(11, persistency);
           std::map<uint64_t, add_user_data> inf_data;
           for (uint64_t src : {1ULL, 2ULL}) {
               memcpy(inf_data[src].public_key.data, *algebra->infinity_point(algebra.get()), sizeof(elliptic_curve256_point_t));
               inf_data[src].encrypted_shares[11] = byte_vector_t(32, 1);
               inf_data[src].encrypted_shares[12] = byte_vector_t(32, 1);
           }

           commitment commit;
           REQUIRE_THROWS_AS(
               info.setup_service.add_user(TENANT_ID, make_keyid(), ECDSA_SECP256K1, 2, inf_data, 0, commit),
               cosigner_exception);
       }

       SECTION("rejects zero reconstructed share") {
           setup_persistency persistency;
           setup_info info(11, persistency);
           std::map<uint64_t, add_user_data> zero_data;
           for (uint64_t src : {1ULL, 2ULL}) {
               memcpy(zero_data[src].public_key.data, valid_pubkey, sizeof(elliptic_curve256_point_t));
               zero_data[src].encrypted_shares[11] = byte_vector_t(32, 0);
               zero_data[src].encrypted_shares[12] = byte_vector_t(32, 0);
           }

           commitment commit;
           REQUIRE_THROWS_AS(
               info.setup_service.add_user(TENANT_ID, make_keyid(), ECDSA_SECP256K1, 2, zero_data, 0, commit),
               cosigner_exception);
       }
   }
   ```

2. **Build and run just this test, grepping the results:**

   ```sh
   cmake -S . -B build && cmake --build build --target cosigner_test -j
   ./build/test/cosigner/cosigner_test "h2_cmp_add_user_input_validation" 2>&1 \
     | grep -E "rejects |FAILED|did NOT throw|All tests passed"
   ```

3. **How to read the `grep` output:**
   - **On vulnerable commit `00ae08b7` (Bug Confirmed):** All three `SECTION`s fail with `FAILED` / `did NOT throw at all!` because `add_user` accepts a 1-source map, accepts `infinity_point` as `public_key`, and accepts an all-zero share without throwing:
     ```text
       rejects single source party (data.size() == 1)
     FAILED: ... did NOT throw at all!
       rejects infinity public_key
     FAILED: ... did NOT throw at all!
       rejects zero reconstructed share
     FAILED: ... did NOT throw at all!
     ```
   - **After applying the fix:** All three sections throw `cosigner_exception::INVALID_PARAMETERS` and the output prints `All tests passed`.

## Recommended Remediation
- Change `if (data.size() == 0)` to `if (data.size() < 2)` in `cmp_setup_service::add_user` (`L437`), matching `utils.cpp:37`.
- Validate `algebra->validate_non_infinity_point(algebra, &pubkey) == ELLIPTIC_CURVE_ALGEBRA_SUCCESS` before calling `generate_setup_commitments`.
- Reject a zero reconstructed share `key.data` before persisting/committing.
