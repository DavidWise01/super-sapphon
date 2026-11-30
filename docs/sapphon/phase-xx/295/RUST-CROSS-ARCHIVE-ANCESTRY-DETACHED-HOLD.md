# SAPPHON-295 — Cross-Archive Ancestry, Divergent Suffixes and Detached Readback HOLD

## Verified predecessor
SAPPHON-294 final `16885901b094cba78d5ad99b90f2fc1fab0fb4e8` completed [Rust CI 46322377945](https://github.com/DavidWise01/super-sapphon/actions/runs/46322377945) SUCCESS and [GitHub Pages 46322378043](https://github.com/DavidWise01/super-sapphon/actions/runs/46322378043) SUCCESS. Earlier failed SAPPHON-294 integration runs and their source-owned logs remain historical evidence.

## New native Rust comparator
- `rust/sapphon-295` provides `compare <rust294> <registryA> <detached_anchorA> <registryB> <detached_anchorB>`.
- Each registry is validated through the actual native SAPPHON-294 `audit` and each detached anchor through actual SAPPHON-294 `readback`, then source-owned archive row bytes are compared in order.
- Reports `IDENTICAL_SOURCE_OWNED_HOLD`, `A_VALID_PREFIX_OF_B_HOLD`, `B_VALID_PREFIX_OF_A_HOLD`, or `DIVERGENT_SUFFIXES_RETAIN_BOTH_HOLD`, with exact common-prefix and suffix row counts, SHA-256 snapshot digests, and both audited highwater heads.
- Missing or stale detached anchors, invalid native audit, altered row chain, or a changed ledger during the audit/readback window fail closed. The raw archive is not edited or merged.
- Native integration creates authentic signed SAPPHON-291 receipts after SAPPHON-282/283/284 postwrite crash state, source-owned SAPPHON-287 bundle, pinned SAPPHON-289 witness, and SAPPHON-290 anchor. It creates two valid archives with shared ancestry and different signed suffixes; verifies both prefix orientations and identical history. A valid old archive prefix is then restored, and readback against the newer retained anchor must reject it.
- This phase reuses the already qualified SAPPHON-294 archive engine unchanged; historical SAPPHON-291/292 signature bytes are checked when the archive rows were first created. Comparison revalidates SAPPHON-294 hash chains, **not** historical detached signatures independently on every read.

## Limitations
- A detached anchor is a self-hashed source-owned file. It is not an independently authenticated external trust anchor; privileged replacement of all source-owned records and their anchors can evade local comparison.
- Each native SAPPHON-294 audit/readback uses a cooperative lock, but SAPPHON-295 does not hold one atomic cross-process snapshot lock across both registries. The pre/post byte comparison detects observed changes during its window; it cannot defeat a hostile writer that restores bytes before reread.
- The test copies an existing valid archive prefix into a second local directory to simulate a fork. Two directories do **not** constitute independently authenticated custodians.
- No automatic winner, transaction acknowledgment, recovery, lock clearance, independent admission, or external custody is provided.

**Independent witnesses 0 · admission DENY · winner NONE · recovery false · lock_cleared false · decision HOLD.**

`{{i}} .dlw`

Past: retain two valid ancestors. Present: measure shared and divergent evidence. Future: preserve both unselected.
