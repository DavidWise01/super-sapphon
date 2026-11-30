# SAPPHON-312 — Frozen Minority Continuity & Coordinated Full-History Rewrite HOLD

## Qualified predecessor
SAPPHON-311 final `11e71376f059b215470da5dc639d3545bf8ab71a`. [Native Rust CI 46469686875](https://github.com/DavidWise01/super-sapphon/actions/runs/46469686875) SUCCESS; [Pages deployment 46469685163](https://github.com/DavidWise01/super-sapphon/actions/runs/46469685163) SUCCESS.

## Implementation
- New standalone Rust CLI `rust/sapphon-312` extends SAPPHON-311 frozen three-archive minority validation across successive observations.
- `snapshot <311> <308> <307> <freeze> <archiveA> <tipA> <cpA> <archiveB> <tipB> <cpB> <archiveC> <tipC> <cpC> stdout` requires native SAPPHON-311 full ancestry assessment before recording a canonical caller-retained source-owned snapshot. It binds the frozen-manifest digest, exact manifest-file bytes, minority C head, checkpoint and detached tip fingerprints, plus an observation hash.
- `compare <snapshot> <311> <308> <307> <freeze> <archiveA> <tipA> <cpA> <archiveB> <tipB> <cpB> <archiveC> <tipC> <cpC>` rejects altered stored snapshot digests and changed retained freeze manifest, reruns SAPPHON-311 native verification, and compares the C minority against the initial snapshot.
- A and B undergo multiple coordinated history rewrites while the originally retained C stays unchanged; output remains `FROZEN_MINORITY_CONTINUES_HOLD`. When C is later rewritten too, output becomes `FROZEN_MINORITY_REPLACED_HOLD`.
- A full attacker replacement of the original freeze manifest while the initial snapshot survives fails closed. Replacement of **both** snapshot and freeze can manufacture a new locally consistent baseline. The regression deliberately demonstrates this remaining limitation, without changing the HOLD gate.
- Malformed receipt-ledger ancestry is rejected by the native SAPPHON-307/308/311 chain.

## Boundaries and custody caveat
- All three archives, their checkpoints, and retained references are **synthetic local test fixtures**. Retaining a manifest outside one simulated rewrite set does not authenticate an actual independent custodian.
- SAPPHON-312 checks structural SHA-256 ancestry and retained minority byte continuity. It does not reauthenticate historical Ed25519 signatures, perform cross-host atomic reads, establish hardware-backed monotonicity or identify a real independent witness.
- A privileged controller able to replace both baseline snapshot and frozen manifest can evade source-owned continuity comparison. A separate authenticated, external protected reference is still required for any stronger claim.
- No quorum election, branch winner, admission, quarantine release, settlement or recovery authorization.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past freezes the minority. Present compares its continuity. Future refuses recovery without independent custody.
