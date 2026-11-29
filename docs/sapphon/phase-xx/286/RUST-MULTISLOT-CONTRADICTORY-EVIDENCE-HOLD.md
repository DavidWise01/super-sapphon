# SAPPHON-286 — Read-Only Witness Comparison & Contradictory Recovery Evidence

## Proven predecessor
SAPPHON-285 final commit `919fffe47e5c853788a856930ead66f86772a380`.
Hosted [SAPPHON-285 native CI 46301169571](https://github.com/DavidWise01/super-sapphon/actions/runs/46301169571) SUCCESS and [Pages 46301168840](https://github.com/DavidWise01/super-sapphon/actions/runs/46301168840) SUCCESS.

## Native implementation
- `rust/sapphon-286` provides `sapphon-286 compare <rust285> <rust283> <snapshotA> <snapshotB> [snapshotC]`.
- Each slot invokes the **actual** SAPPHON-285 read-only recovery auditor on its retained directory. The comparator validates the strict 285 output schema, SHA-256 markers, required HOLD fields, and exit classification.
- Compare every original digest and observed successor highwater without merging ledgers or selecting a winning row. Preserve slot order and slot results; the output distinguishes `SOURCE_OWNED_AGREEMENT` from `CONTRADICTORY_EVIDENCE`.
- Explicit reasons: `UNREADABLE_EVIDENCE`, `INTENT_DIVERGENCE`, `ATTEMPT_DIVERGENCE`, `ACK_DIVERGENCE`, `HIGHWATER_DIVERGENCE`, `CLASS_DIVERGENCE`, `CONFLICTING_SUCCESSOR`.
- Native test cases create actual 284 crash-before-write, crash-after-write, competing 283 successor, and invalid intent states. For each audit, SHA-256 hashes of every file in every slot must be identical before and after.
- No slot is asserted independent merely because its directory differs. All slots are source-owned unless external authenticated custody is separately established.

## Verification boundary
A malformed 285 output or missing requested slot fails closed. Untrusted or replaced auditor binaries are outside the proven boundary. Multiple local directories do not prove independent witnesses or actual filesystem power-loss durability. Contradictory original historical forks remain retained without election. This build does not add a remote transport or independent signed custody.

**Independently authenticated witnesses = 0 · independent admission = DENY · winner = NONE · recovery_authorized = false · lock_cleared = false · decision = HOLD.**

`{{i}} .dlw`

Past: retain every reported intention. Present: compare every observation. Future: no mutation or admission by local agreement alone.
