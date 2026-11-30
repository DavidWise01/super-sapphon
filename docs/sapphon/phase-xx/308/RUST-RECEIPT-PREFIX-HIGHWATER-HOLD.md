# SAPPHON-308 — Cross-Session Signed-Receipt Prefix, Detached Highwater & Rewrite HOLD

## Verified predecessor
SAPPHON-307 final `4c5e2897a89576a1c9098fca22860eb17b388f34`; [Rust CI run 46446714361](https://github.com/DavidWise01/super-sapphon/actions/runs/46446714361) SUCCESS and [GitHub Pages deployment 46446711885](https://github.com/DavidWise01/super-sapphon/actions/runs/46446711885) SUCCESS.

## Native implementation
- `rust/sapphon-308` is a standalone read-only checkpoint reader. It has no private keys, mutating archive commands, quorum authority or recovery calls.
- `capture <rust307> <receipt_archive> <current_tip_anchor> <challenge64> stdout`: calls native SAPPHON-307 hash-chain `audit` and exact detached tip `readback` to qualify current receipt history, then emits a canonical two-line self-hashed checkpoint with exact historical row count, final row hash, SHA-256 of the byte-exact prefix and caller challenge.
- `verify <checkpoint> <rust307> <receipt_archive> <current_tip_anchor> <challenge64>`: validates canonical checkpoint formatting/digest/challenge, requires current history to pass native 307 audit/readback, and checks its pinned prefix's exact row hash **and** complete prefix digest. Valid append-only extension is observationally accepted, never authoritative.
- Regression tests exact checkpoint readback, valid append-only extension, challenge mismatch, valid-prefix rollback beneath retained later checkpoint, stale current tip, substituted ancestor, tampered and truncated checkpoints, and full replacement of history **and** reference pin.
- The full replacement case demonstrates the essential limitation: both source-owned hashes and newly self-hashed checkpoints can agree after coordinated forgery if the retained outside-scope reference is also attacker-controlled.

## Qualification boundary
- The test uses synthetic SHA-256-valid SAPPHON-307 structural rows, **not newly signed Ed25519 custody receipts**. Native SAPPHON-307 signed receipt qualification was previously passed, but SAPPHON-308 does not reauthenticate signatures on historical rows.
- The checkpoint is caller retained and self-hashed, not an authenticated external custody attestation or hardware monotonic register. An actor who can replace both archived rows and retained checkpoints can evade this local mechanism.
- Native 307 qualification and subsequent snapshot checks are separate processes and cannot guarantee protection against privileged concurrent mutation or rollback-and-restore races.
- The archive and full SAPPHON-307 ancestry are not modified by this verifier. A cooperating lock file may be created when native 307 audit/readback is invoked.
- No independent witness identity, external consensus, quarantine clearance, election, admission or recovery authority is established.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past pins the signed-receipt prefix. Present validates ancestry without rewriting. Future requires independently authenticated custody.
