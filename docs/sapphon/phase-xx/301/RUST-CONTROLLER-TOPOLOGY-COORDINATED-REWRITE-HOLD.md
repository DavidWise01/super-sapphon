# SAPPHON-301 — Controller Topology, Claim Separation & Coordinated Rewrite HOLD

## Qualified predecessor
SAPPHON-300 final commit `a0955a06d4d698813bc383756e9c39ed341a7e20`. [Rust CI 46429933915](https://github.com/DavidWise01/super-sapphon/actions/runs/46429933915) SUCCESS and [GitHub Pages 46429933043](https://github.com/DavidWise01/super-sapphon/actions/runs/46429933043) SUCCESS.

## Implementation
- `rust/sapphon-301` is a native Rust, read-only topology auditor. Command: `assess <rust300> <rust299> <rust298> <manifest> <archiveA> <anchorA> <archiveB> <anchorB> <archiveC> <anchorC>`.
- It validates a canonical source-owned enrollment manifest (slots A, B, C), records each claimed domain, controller and public-key SHA-256 fingerprint, verifies the exact manifest self-digest, and invokes native SAPPHON-300 three-archive reconciliation. The native chain then revalidates SAPPHON-299 pairwise comparisons and SAPPHON-298 archive ancestry and detached readback.
- Explicitly classifies one shared controller, repeated controller labels, repeated key fingerprints or domains, and unique **but unverified** controller claims. Every outcome remains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, and `decision=HOLD`.
- The simulated attacker rewrites **all three** source-owned archived histories and **all three** local detached self-hashed anchors into a new, internally consistent history. SAPPHON-300 then sees agreement. SAPPHON-301 still denies quorum. The test proves the impossibility of detecting the common-controller rewrite from its all-compromised local artifacts, not positive resistance to undetectable rewriting.
- Regression additionally checks false independent labels, duplicate key identity claims, forged manifest bytes without digest recomputation, and an individual archive rollback where the later detached anchor survives.

## Security boundary
- A self-hashed manifest is NOT independently enrolled custody identity. A controlling source can replace the manifest, archive and anchors together; the auditor cannot attest to controller reality.
- Neither filenames nor claimed domains constitute separate controllers or independent cryptographic witnesses. Even three distinct key pairs may be controlled by one actor.
- A source-owned three-way majority is **never** eligible for independent quorum, external timestamp, admission or recovery authority.
- This phase uses synthetic SHA-256 structural archive fixtures; it does not create freshly verified Ed25519 challenge receipts. That earlier signed-append test remains in SAPPHON-298.
- No verified external custody, independent enrollment, external irreversible checkpoint or hardware-backed anti-rollback is established.

**Independent witnesses = 0 · quorum authority = NONE · admission = DENY · winner = NONE · recovery = HOLD.**

`{{i}} .dlw`

Past: three source-owned histories. Present: reveal shared custody assumptions. Future: do not promote a claim into independent authority.
