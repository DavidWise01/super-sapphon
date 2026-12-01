# SAPPHON-334 — Frozen Signed-Minority Challenge Highwater & Cross-Session Replay Protection HOLD

## Qualified predecessor
SAPPHON-333 final commit `89eee4a74f71be931396866de14c54bf829e9148` with [native Rust CI 46553787510](https://github.com/DavidWise01/super-sapphon/actions/runs/46553787510) SUCCESS and [Pages deployment 46553785444](https://github.com/DavidWise01/super-sapphon/actions/runs/46553785444) SUCCESS.

## New Rust implementation
- `rust/sapphon-334` adds a persistent, bounded (1,024-row), SHA-256-linked challenge-consumption history over SAPPHON-333's original signed-minority-C freeze and source-owned three-copy SAPPHON-332 reconciliations.
- `observe <registry334> <expected_head64> <outside_freeze_sha256> <challenge64> <rust333> <freeze333> <original_cpC> <original_refC> <rust332> <rust330> <rust329> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` acquires a Linux advisory lock and validates its complete historical row chain, expected highwater, challenge uniqueness, fixed frozen-minority manifest digest and SAPPHON-333's independently performed original-C prefix check against the current C archive. It repeats the source-owned assessment, then appends a durable row using `fsync`.
- `audit <registry334> [expected_head]`, `capture <registry334> stdout`, and `readback <registry334> <detached_anchor334>` compare local historical state to a detached **caller-retained**, NOT independently protected, highwater snapshot.
- Native 334 rejects replayed challenge nonces, stale expected heads, frozen manifest digest changes and original minority replacement across successive source-owned reconciliations. Source-owned 334 observation receipts include the SHA-256 of the current verified SAPPHON-333 assessment; each new challenge carries the same original freeze fingerprint.

## Adversarial qualification
- End-to-end Rust tests and release builds of the signed-challenge ancestry pipeline, plus synthetic canonical SHA-256-valid signed-challenge history fixtures. No claim is made that the test rows are freshly or independently Ed25519-authenticated. Actual issuer signatures were qualified in SAPPHON-329/330.
- Session 1: original A/B/C and original C freeze, consume nonce 1, capture first 334 highwater; prove replay and stale expected highwater reject. Session 2: coordinated A/B rewrite while original C survives, consume nonce 2, check first detached 334 anchor is stale and replay nonce 2 rejects.
- Session 3: rewrite current C while original freeze remains pinned. Native SAPPHON-333 must reject the rewritten historical C prefix; SAPPHON-334 must not append an observation. Substituting the attacker C freeze while retaining the original fingerprint must fail.
- Finally replace all source-owned archives, historical C freeze, expected outside fingerprint and 334 registry: a newly consistent local history passes source-owned structural checks but still provides no independent witness or recovery authorization.

## Limits and HOLD
- Source-controlled SHA-256 hashes, local copy count, issuer observations and a pinned external-looking digest are not independently held custody. The 334 registry uses a cooperating-process advisory lock only; there is no distributed atomic snapshot and no issuer-independent nonce service. A caller able to replace every local anchor can replace the history undetected by local-only comparison.
- The new signed minority replay gate is an explicit invocation; older phase binaries are unchanged and callable independently.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past preserves the signed minority. Present consumes every challenge once. Future awaits an authenticator that can retain evidence beyond the source controller's reach.
