# Malicious Client Deterministically Corrupts ECDSA Recovery ID (`signature.v`) on 100% of Completed BAM Signatures

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Server recovery-ID assignment and signature verification: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner_server.cpp#L887-L959
- `make_sig_s_positive` recovery-ID flip logic: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner.cpp#L227-L236
- `GFp_curve_algebra_verify_signature` (checks only `r` and low-`s`, ignores y-parity/`v`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/GFp_curve_algebra/GFp_curve_algebra.c#L812-L898
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Unbound Sign in `bam_well_formed_proof`:** During BAM signing, the client computes both partial signature components $u \equiv (m + r(x_C + \delta)) k_C^{-1} \bmod q$ and $v \equiv r k_C^{-1} \bmod q$ and encrypts $u + v \cdot x'_S$ into $S$. `bam_well_formed_proof::verify_signature_proof` proves only that $S$ is a well-formed homomorphic combination of bounded integers $(a, b)$ and does not bind the sign of $(a, b)$ to $+k_C^{-1}$ or $+R_{\text{corrected}}$.
2. **Parity-Blind Final Verification (`bam_ecdsa_cosigner_server.cpp:945-958`):**
   - After decrypting $S$ and scaling by $(k_S + \text{hash\_shift})^{-1} \bmod q$, the server unconditionally sets `signature.v = (overflow ? 2 : 0) | (is_odd_point(corrected_R) ? 1 : 0)` assuming the decrypted scalar corresponds to $+R_{\text{corrected}}$.
   - It then calls `make_sig_s_positive` (`L946`), which negates `s` and toggles `v ^= 1` whenever `s > q/2`, followed by `GFp_curve_algebra_verify_signature` (`L949`), which verifies only $x(s^{-1}(mG + rQ)) \equiv r \pmod q$ and $2s < q$—completely invariant to $(s, R) \mapsto (-s, -R)$.
3. **100% Deterministic Corruption of `v`:** If a malicious client replaces $(u, v)$ with $(q - u, q - v)$ before random blinding and proof generation, the honest server decrypts $s_{\text{raw}} = q - s_{\text{honest}} \equiv -s_{\text{honest}} \pmod q$:
   - If $s_{\text{honest}} \le q/2$: $s_{\text{raw}} > q/2$, so `make_sig_s_positive` negates $s_{\text{raw}}$ back to $+s_{\text{honest}}$ **and flips `v ^= 1`**, assigning the y-parity of $-R_{\text{corrected}}$ to $+s_{\text{honest}}$.
   - If $s_{\text{honest}} > q/2$: $s_{\text{raw}} \le q/2$, so `make_sig_s_positive` keeps $s = -s_{\text{honest}}$ **without flipping `v`**, leaving $+R_{\text{corrected}}$'s parity on $-s_{\text{honest}}$.
   In every case, `GFp_curve_algebra_verify_signature` returns `ELLIPTIC_CURVE_ALGEBRA_SUCCESS` and the server outputs a completed signature whose recovery ID `v` is wrong (`v ^ 1`).

## Impact
- **Direct §1.2.4 Violation (Zero Preconditions):** Every completed BAM signing session involving a malicious client passes all server checks and outputs an invalid `recoverable_signature`. Any consumer using public-key recovery (e.g., Ethereum `ecrecover` / `secp256k1_ecdsa_recover`) reconstructs $-R$ instead of $+R$, recovering a completely different public key ($-Q - 2 m r^{-1} G \neq Q$).

## How to Verify
1. **Algebraic Verification:** Check bam_ecdsa_cosigner_server.cpp and GFp_curve_algebra.c: confirm that `EC_POINT_get_affine_coordinates` discards the y-coordinate (`NULL` third pointer on `L875`) and `signature.v` is never passed to or checked against the reconstructed point.
2. **Defensive Regression Test (Catch2):** In `test/cosigner/bam_test.cpp`:
   - In a test case covering BAM signing (for `ECDSA_SECP256K1`), negate the client's `u` and `v` scalars modulo `q` prior to `bn_randomize_with_factor` and `bam_well_formed_proof::generate_signature_proof`.
   - Observe that `server.verify_partial_signature_and_output_signature(...)` returns without throwing, `GFp_curve_algebra_verify_signature` succeeds, yet `secp256k1_ecdsa_recover` (using `(sig.r, sig.s, sig.v)`) fails to recover `derived_public_key` (whereas flipping `sig.v ^= 1` recovers it).
   - After fixing, assert that `verify_partial_signature_and_output_signature` rejects the negated partial signature.

## Recommended Remediation
Before calling `make_sig_s_positive`, verify that the un-normalized `s_bn` satisfies the full point equation including y-parity (`s_bn * corrected_R == m * G + r * derived_public_key`), or extend signature verification to check that the y-coordinate parity of `s^{-1}(mG + rQ)` equals `signature.v & 1` after `make_sig_s_positive`, throwing `cosigner_exception::INTERNAL_ERROR` on mismatch.
