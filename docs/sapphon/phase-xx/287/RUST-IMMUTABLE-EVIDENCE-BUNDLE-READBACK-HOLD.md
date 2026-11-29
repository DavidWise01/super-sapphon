# SAPPHON-287 — Immutable Evidence Bundles, Cross-Session Readback & Witness Provenance

## Predecessor qualification
SAPPHON-286 initially failed Rust compilation at `0838aa9e32ff03429e062ad25821c941c279b93a`. The concrete missing lifetime and inferred map-type errors were repaired at `7446d148d0efce73968c1f17ef4aa720a3ba6c5b`, whose hosted [CI 46302229276](https://github.com/DavidWise01/super-sapphon/actions/runs/46302229276) completed SUCCESS. The earlier [Pages 46301693346](https://github.com/DavidWise01/super-sapphon/actions/runs/46301693346) completed SUCCESS. This history is retained, not rewritten.

## Native SAPPHON-287
- `rust/sapphon-287` is a separate read-only native executable. It can emit a deterministic bounded manifest to **stdout**, verify a captured manifest against live read-only state, and compare two retained manifests without selecting a winner.
- `capture <label> <state_dir> <rust285> <rust283> stdout` binds four existing files: intent, attempt, ack, key-ledger. Each file is represented by its exact size and SHA-256 digest, with absence explicitly reported. A complete source-owned 285 audit line is separately hashed; a final SHA-256 binds the complete ordered bundle.
- `verify <manifest> <label> <state_dir> <rust285> <rust283>` checks the bundle's internal hash, reobserves original files and underlying 285 audit and requires exact byte-for-byte equality. Neither state nor acknowledgment is written.
- `compare <bundleA> <bundleB>` checks both self-contained bundle hashes and reports either `EXACT_SOURCE_OWNED` or `DIVERGENT_RETAIN_BOTH`. Both original bundle files remain untouched.
- In native integration tests, 284 child-process crash-before-write and crash-after-write evidence, native conflicting 283 successor state, retained cross-session readback, tamper rejection, and state snapshot nonmutation are exercised.

## Limits
A self-hashed manifest protects accidental or uncoordinated modification, **not malicious full replacement of both bundle and hash**. Local labels and files do not attest external identity, third-party custody, durable power-loss behavior or trusted UTC. Cross-session readback means a second invocation on retained source-owned bytes; no independent remote custodian is claimed. No repair, retry, acknowledgment, lock clearance, fork winner or recovery is authorized.

**Independent witnesses: 0 · admission DENY · winner NONE · recovery false · lock_cleared false · decision HOLD.**

`{{i}} .dlw`

Past retains exact records; present verifies equality without rewriting; future stays unselected.
