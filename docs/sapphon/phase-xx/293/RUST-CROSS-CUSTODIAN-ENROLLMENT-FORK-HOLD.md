# SAPPHON-293 — Cross-Custodian Challenge Replay, Enrollment Fork Retention & Detached Trust Anchors

## Frozen, qualified predecessor
SAPPHON-292 final `ec731dd388f19b10706eae659cb89893b072d278`.
[Hosted Rust Actions 46318914952](https://github.com/DavidWise01/super-sapphon/actions/runs/46318914952) SUCCESS and [Pages 46318914638](https://github.com/DavidWise01/super-sapphon/actions/runs/46318914638) SUCCESS.

## New native Rust qualification
- `rust/sapphon-293` exposes `compare <rust292> <enrollA> <custA> <pubA> <receiptA> <sigA> <anchorA> <nonceA> <enrollB> <custB> <pubB> <receiptB> <sigB> <anchorB> <nonceB>`.
- Each side is validated through the actual SAPPHON-292 pinned-key verifier, which invokes SAPPHON-291 Ed25519 receipt signature verification against the retained SAPPHON-290 detached anchor. Failed signatures or substituted enrollment never become accepted observations.
- Canonical upstream fields, HOLD safety fields, custodian labels and all SHA-256 shaped data are checked before comparing.
- Classification distinguishes `CROSS_CUSTODIAN_CHALLENGE_REUSE`, `SAME_CUSTODIAN_ENROLLMENT_FORK`, `SIGNED_ANCHOR_DIVERGENCE`, and separately notes `DIFFERENT_CUSTODIAN_CLAIMS`. Agreement is only `SOURCE_OWNED_CONSISTENCY_ONLY_HOLD`.
- Native regression exercises source-owned conflicting registries, real detached signed receipts, different signing keys and custodian labels, challenge replay, same-identity conflicting enrollment, divergent signed heads, forged signatures, and immutable predecessor transaction files.
- All original contradictory receipts and historical source-owned forks remain unselected.

## Trust and proof boundary
- Two verified source-owned signatures do not establish two independent custodians, even if the labels or keys differ. The challenge is supplied by the test harness; there is **no global authenticated replay register**.
- No trusted enrollment authority, detached authenticated trust root, independent readback, remote custody, or power-loss-resistant monotonic state has been established.
- Host execution, compiled Rust and live Pages deployment require separate GitHub Actions verification for this commit.
- No operation can elect a fork winner, release quarantine, acknowledge an uncertain transaction, or authorize recovery.

**Independently authenticated witnesses = 0 · independent admission = DENY · winner = NONE · recovery_authorized = false · lock_cleared = false · decision = HOLD.**

`{{i}} .dlw`

Past keeps both enrollment histories. Present verifies exact signed challenges. Future rejects premature claims of independence.
