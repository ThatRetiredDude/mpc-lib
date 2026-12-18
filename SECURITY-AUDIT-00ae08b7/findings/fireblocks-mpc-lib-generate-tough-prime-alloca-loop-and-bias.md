# `alloca()` Inside Loop (Compiler-Dependent Stack Overflow) & Sattolo Permutation Bias in `generate_tough_prime`

**Repository:** https://github.com/fireblocks/mpc-lib
**Audited commit:** [`00ae08b7f1bd`](https://github.com/fireblocks/mpc-lib/tree/00ae08b7f1bdbb887aedece384aca2f942aae432)

## Affected code (commit `00ae08b7f1bdbb887aedece384aca2f942aae432`)
- `alloca()` and `% i` Sattolo shuffle in `generate_permutation`: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/algebra_utils/algebra_utils.c#L38-L67
- Nested loop calling `generate_permutation` up to 200,000 times: https://github.com/fireblocks/mpc-lib/blob/00ae08b7f1bdbb887aedece384aca2f942aae432/src/common/crypto/algebra_utils/algebra_utils.c#L156-L162
- Disclosure channel (`SECURITY.md`): https://bugcrowd.com/engagements/fireblocks-mbb-og2

## Summary of Findings
1. **Unbounded `alloca()` Growth Upon Inlining (`algebra_utils.c:38-67, 156-162`):**
   - `static generate_permutation(uint8_t* permutation, const uint32_t permutation_size)` allocates `uint8_t* random_storage = (uint8_t*)alloca(permutation_size);` (`L41`).
   - `generate_tough_prime` invokes `generate_permutation` inside an outer retry loop (`RETRY_LIMIT = 100`) and inner search loop (`2000` iterations)—up to **200,000 calls** per prime generation.
   - Because `generate_permutation` is file-local (`static`) and small, optimizing compilers or LTO passes that inline it into `generate_tough_prime` bind each `alloca` to the caller's stack frame, accumulating up to $200{,}000 \times 256 \approx 51\text{ MB}$ without reclaiming memory until `generate_tough_prime` returns—exceeding standard Linux/macOS thread stacks (512 KB–8 MB).
2. **Sattolo's Algorithm & Modulo Bias (`algebra_utils.c:56-62`):**
   - The shuffle loop computes `uint32_t j = random_storage[i] % i;` for `i` down to `1`, which selects `j ∈ [0, i-1]` (excluding `i`). This is Sattolo's algorithm (producing only single-cycle derangements, never fixed points) with modulo bias when `i` does not divide `256`.

## Impact
Risk of stack-overflow crash (`SIGSEGV`) during BAM / Damgård-Fujisaki key generation depending on compiler inlining heuristics and worker-thread stack size, plus non-uniform subset selection of small prime factors.

## How to Verify
1. **Code Inspection:** Inspect algebra_utils.c:38-67 and L156-L162.
2. **Compiler & Unit Verification:**
   - Compile `algebra_utils.c` with `-O3 -fstack-usage` or disassemble `generate_tough_prime` to check whether `generate_permutation` is inlined or forced out-of-line solely due to `alloca`.
   - Call `generate_permutation` repeatedly in a unit test and observe that `permutation[k] == k` never occurs (0 fixed points across all trials), confirming Sattolo's algorithm instead of uniform Fisher-Yates.

## Recommended Remediation
- Allocate `random_storage` once outside the loop in `generate_tough_prime` (or use a fixed-size stack buffer / single `malloc`), removing `alloca()` completely.
- Fix the shuffle index to uniform rejection-sampled selection in `[0, i]` (`% (i + 1)` with rejection sampling to avoid modulo bias).
