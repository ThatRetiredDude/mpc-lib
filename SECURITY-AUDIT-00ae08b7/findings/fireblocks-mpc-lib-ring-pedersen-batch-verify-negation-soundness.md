# 50% Soundness Break on Negated Commitments in `ring_pedersen_verify_batch_commitments*` (and `batch_response_verifier::process_ring_pedersen`)

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- `ring_pedersen_verify_batch_commitments_internal`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/ring_pedersen.c#L1139-L1195
- `ring_pedersen_verify_batch_commitments` (exported API): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/commitments/ring_pedersen.c#L1253-L1322
- Related batch check in MtA (`process_ring_pedersen`): https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/cosigner/mta.cpp#L1261-L1342
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. `ring_pedersen_generate_key_pair` generates safe primes $p, q \equiv 3 \pmod 4$, $N = pq$, $t = r^2 \bmod N \in QR_N$, and $s = t^\lambda \bmod N \in QR_N$. Every valid commitment $C_i = s^{x_i} t^{r_i} \bmod N$ lies in $QR_N$, whereas $-1 \bmod N \notin QR_N$ has order $2$ in $\mathbb{Z}_N^*$.
2. Both `ring_pedersen_verify_batch_commitments_internal` (`L1139-L1195`) and the exported `ring_pedersen_verify_batch_commitments` (`L1253-L1322`) sample 40-bit random exponents $\gamma_i$ (`gamma &= 0xffffffffff`, without even rejecting `gamma == 0`) and test only:
   $$t^{\sum \gamma_i(\lambda x_i + r_i) \bmod \phi(N)} \equiv \prod C_i^{\gamma_i} \pmod N$$
3. Neither function verifies that $C_i \in QR_N$ (or even $0 < C_i < N$). If a prover negates any non-empty subset $S$ of commitments ($C_i' = N - C_i$, which `ring_pedersen_verify_commitment` deterministically rejects), the batch product acquires $(-1)^{\sum_{i \in S} \gamma_i} \bmod N$. Because each $\gamma_i$ is uniform, $\sum_{i \in S} \gamma_i$ is even with probability **1/2 (50%)**, causing the batch verifier to return `RING_PEDERSEN_SUCCESS` on invalid commitments. (The same 2-torsion cancellation applies to negated $E_i, F_i$ in `mta.cpp:1261-1342`.)

## Impact
Breaks soundness of the exported `COSIGNER_EXPORT ring_pedersen_verify_batch_commitments` API from the intended $2^{-40}$ to $1/2$ (50%) for negated commitments (`SECURITY-MODEL.md` §4.2, §4.7).

## How to Verify
1. **Mathematical Check:** Verify at ring_pedersen.c:1141-1195 that no Legendre/Jacobi or quadratic-residuosity check is applied to `commitments[i]`. For any valid commitment $C$, $(-C)^{\gamma} = C^{\gamma}$ whenever $\gamma$ is even.
2. **Defensive Regression Test (Catch2):** In `test/crypto/commitments/ring_pedersen_test.cpp`, create a valid commitment $C$, replace it with $C' = N - C$, verify `ring_pedersen_verify_commitment` rejects $C'$, and invoke `ring_pedersen_verify_batch_commitments` across 20 trials—observing ~50% false `RING_PEDERSEN_SUCCESS` returns.

## Recommended Remediation
Retain prime factors $(p, q)$ in `ring_pedersen_private_t` and verify $(\frac{C_i}{p}) = (\frac{C_i}{q}) = +1$ (alongside `0 < C_i < N`, `gcd(C_i, N) == 1`, and `gamma != 0`) for every `commitments[i]` before batch exponentiation. (Note: forcing `gamma` to be odd is insufficient because negating two commitments would then pass with 100% probability.)
