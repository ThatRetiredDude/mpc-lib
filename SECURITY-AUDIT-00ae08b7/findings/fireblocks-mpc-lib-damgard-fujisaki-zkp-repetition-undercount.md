# Damgård-Fujisaki Parameter ZKP Drops Dominant Soundness Bound (`Bound A`), Reducing BAM Client ZKP Soundness to $2^{-17}$

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- Erroneous repetition lookup table (`l >= 8` and `l >= 16` branches): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/damgard_fujisaki_zkp.c#L43-L168
- Verifier repetition loop: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/zero_knowledge_proof/damgard_fujisaki_zkp.c#L584-L631
- BAM server call site & `OPTIMIZED_DAMGARD_FUJISAKI_CHALLENGE_BITSIZE = 40U`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/bam_ecdsa_cosigner_server.cpp#L453-L458 and https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/include/cosigner/bam_ecdsa_cosigner.h#L37
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Inverted Dominance Analysis (`damgard_fujisaki_zkp.c:79-165`):**
   - Line 85 documents the required repetition count for 128-bit statistical soundness as:
     $$r = \left\lceil \frac{128}{\min(\text{denom}_A, \text{denom}_B)} \right\rceil$$
     where $\text{denom}_A(l, n, t) = t + n \log_2(1 - 2^{-l/n}) - n$ and $\text{denom}_B(l, n) = -\log_2(2^{-l} + 2^{-l/n})$.
   - Because $\min(\text{denom}_A, \text{denom}_B)$ governs the denominator, the **smaller** denominator determines $r$. As $l$ increases from 5 to 8, 16, and 40, $\text{denom}_B$ grows linearly ($\approx l/n$), whereas $\text{denom}_A$ saturates at $t - n$ ($\approx 3.06$ for $n=1$, $\approx 2.24$ for $n=2$).
   - Line 119 erroneously states `// Here Bound B dominates cleanly and does not depend on t` and computes $r$ from $\text{denom}_B$ alone:
     | Bucket | Dimension $n$ | Bound A Requirement | Code Constant |
     |---|---|---|---|
     | $8 \le l < 16$ | $1$ | $\ge 42$ | `19` |
     | $8 \le l < 16$ | $2$ | $\ge 63$ | `33` |
     | $l \ge 16$ | $1$ | $\ge 42$ | `14` |
     | $l \ge 16$ (**BAM: $l=40$**) | **$2$** | **$\ge 58$** | **`17`** |
2. **Concrete Soundness Collapse ($2^{-17}$):**
   - Suppose a malicious prover constructs $N = pq$ (Blum integer), $t = r^2 \bmod N \in QR_N$, and $s_0 = -t^{\lambda_0} \bmod N \notin \langle t \rangle$ (order $m = 2$ modulo $\langle t \rangle$).
   - In each repetition $i \in [0, 16]$, the verifier checks $t^{z_i} \equiv A_i \cdot s_0^{c_{i,0}} \cdot s_1^{c_{i,1}} \pmod N$ with 40-bit challenges $c_{i,j}$. Whenever $c_{i,0}$ is even (probability $1/2$), $(-1)^{c_{i,0}} = +1$, so $s_0^{c_{i,0}} \in \langle t \rangle$ and $z_i = r_i + c_{i,0}\lambda_0 + c_{i,1}\lambda_1 \bmod \phi(N)$ satisfies the check.
   - Across $17$ repetitions, all $17$ challenges $c_{i,0}$ are simultaneously even with probability $2^{-17} = 1/131{,}072$ (trivial offline Fiat-Shamir grinding). Similarly, for $n = 1, l \ge 16$ (`r = 14`), soundness drops to $2^{-14}$ (1/16,384).
   - Unlike §3.1 (degenerate $s_i = 1$, which preserves hiding), choosing $s_0 = u \cdot t^{\lambda_0}$ with $u \notin \langle t \rangle$ of order $m$ **breaks the hiding property** of honest commitments $C = s_0^{x} s_1^{y} t^{\mu} \bmod N$, leaking $x \bmod m$ via $C^{(p-1)/m} \bmod p$.

## Impact
- **Broken Claimed 128-Bit ZKP Soundness (`SECURITY-MODEL.md` §4.2, §4.7):** Allows a malicious prover to forge a `damgard_fujisaki_parameters_zkp` for $s_0 \notin \langle t \rangle$ in milliseconds of offline hashing and break commitment hiding modulo small $m$.
- **BAM-Specific Qualification:** In BAM keygen (`bam_ecdsa_cosigner_server.cpp:527`), the honest server pads $x' = x_S + r_{\text{pad}} \cdot q$ with a fresh 63-bit random $r_{\text{pad}}$ before forming a single commitment to $(x', r_{\text{paillier}})$. Thus, leaking $(x' \bmod m, r_{\text{paillier}} \bmod m)$ does not directly recover the server's long-term ECDSA share $x_S$ (§1.2.1), though it leaks committed residue bits of $(x', r_{\text{paillier}})$ and directly breaks hiding for any unpadded caller of the exported `damgard_fujisaki_parameters_zkp_verify` API with $l \ge 8$. (Server-setup proofs via `paillier_commitment_damgard_fujisaki_parameters_zkp_verify` use $l = 1$ with 128 repetitions and are unaffected.)

## How to Verify
1. **Formula Verification:** Plug $l = 40, n = 2, t = 4.24$ into the exact formula at damgard_fujisaki_zkp.c:83-85:
   - $\text{denom}_A = 4.24 + 2\log_2(1 - 2^{-20}) - 2 \approx 2.24 \implies \lceil 128 / 2.24 \rceil = 58$.
   - $\text{denom}_B = -\log_2(2^{-40} + 2^{-20}) \approx 20 \implies \lceil 128 / 20 \rceil = 7$ (at $l=16$: $\lceil 128 / 7.994 \rceil = 17$).
   - Confirm that `min(denom_A, denom_B) = denom_A`, yet lines 117–165 use `denom_B`, returning `17`.
2. **Defensive Verification Check:** Inspect `damgard_fujisaki_parameters_zkp_verify` (`L584-L631`) with `challenge_bitlength = 40` and `dimension = 2` to verify that only 17 iterations run and that no quadratic-residuosity check is performed on `pub->s[j]`. Write a unit test asserting that `damgard_fujisaki_compute_required_repetitions(l, n)` returns $\ge \lceil 128 / \min(\text{denom}_A, \text{denom}_B) \rceil$ for all $l \in [1, 128]$ and $n \in \{1, 2\}$.

## Recommended Remediation
Update `damgard_fujisaki_compute_required_repetitions` to honor $\min(\text{denom}_A, \text{denom}_B)$ across all buckets (at least $r = 42$ for $n=1$ and $r = 58$ for $n=2$ under the bounded-subgroup assumption, or $r = 128$—matching `paillier_commitment_damgard_fujisaki_parameters_zkp_verify`—to guarantee full $2^{-128}$ soundness against arbitrary order-2 non-residues $u \notin \langle t \rangle$).
