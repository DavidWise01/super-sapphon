# SAPPHON-298 — Persistent Signed-Challenge Archive & Detached Readback HOLD

## Qualified predecessor
SAPPHON-297 final commit `99dd7b07570de4fb902f883cd054a0e13858ee01`. [GitHub Actions 46426381580](https://github.com/DavidWise01/super-sapphon/actions/runs/46426381580) SUCCESS and [Pages 46426380426](https://github.com/DavidWise01/super-sapphon/actions/runs/46426380426) SUCCESS.

## New native Rust
- `rust/sapphon-298` is a separate persistent, source-owned append-only signed-challenge archive. Original transaction state, earlier archived proofs, keys and detached anchor files are not mutated.
- `append <archive> <rust297> <receipt> <sig> <proof> <checkpoint> <rust296> <rust294> <registry> <anchor> <inclusionNonce> <enrollment> <custodian> <pubkey> <custodyNonce>` reruns native SAPPHON-297 signature and pinned-key verification, including exact SAPPHON-296 inclusion proof against current SAPPHON-294 archived evidence and detached highwater. On successful revalidation it synchronously appends a SHA-256 chained record under an advisory Linux flock.
- Each row records sequence, custodian identity claim, custody nonce, included proof hash, signed receipt hash, detached signature hash, source-owned enrollment record hash, previous row hash and current row hash.
- Bit-identical signed challenge repeats are rejected. Verified contradictory observations are retained with explicit HOLD classifications: same-custodian same nonce with distinct proof; cross-custodian nonce reuse; same-label enrollment fork; or signed proof fork.
- `audit <archive> [expected_head]` replays full SHA-256 row ancestry and optionally requires a previously retained head. `capture <archive> stdout` emits a source-owned two-line detached highwater anchor. `readback <archive> <retained_anchor>` requires byte-exact local readback, detecting rollback when a later anchor survives.
- Native regression uses postwrite SAPPHON-284 transaction, source SAPPHON-287 bundle, signed SAPPHON-291 receipt, enrolled SAPPHON-292 signer, two SAPPHON-294 archive forks, SAPPHON-296 inclusion proofs and detached SAPPHON-297 signed challenges. It exercises duplicate replay after process restart, conflicting signed proofs, distinct signer labels, forged signature, public-key substitution, altered retained anchor, rollback of an otherwise valid archive prefix and byte-exact original transaction nonmutation.

## Verification boundary
- All signer identities, enrolled keys, signatures and source-owned archive files in CI are synthetic. Valid Ed25519 signatures establish proof of possession only; they do **not** constitute independently authenticated external custody.
- This archive is append-only for cooperating application callers, not immutable against a privileged local actor. `flock` is advisory. The detached anchor is self-hashed; privileged rollback of both archive and retained anchor is not detected.
- Replay is retained as contradictory signed evidence, not admitted as a new independent witness. There is no externally authenticated global challenge highwater, trusted clock, remote custody, quorum or recovery authority.
- Native verification and the subsequent hash/read/append are separate operations; a hostile actor changing upstream paths during that gap is outside the protected boundary. Verified run evidence must be reported only after GitHub Actions passes.

**Independently authenticated witnesses = 0 · independent admission DENY · winner NONE · recovery_authorized false · lock_cleared false · decision HOLD.**

`{{i}} .dlw`

Past keeps every source-owned signed claim. Present rejects exact replay and archives contradictions. Future grants no recovery without independently authenticated custody.
