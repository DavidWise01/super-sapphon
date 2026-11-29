# SAPPHON-277 — Immutable Rust Anchor Export, Signed Receipt Replay & Custody HOLD

## Verified predecessor
SAPPHON-276 final hosted [Actions 46294358813](https://github.com/DavidWise01/super-sapphon/actions/runs/46294358813) and [Pages 46294358418](https://github.com/DavidWise01/super-sapphon/actions/runs/46294358418) completed SUCCESS at `e0bc1824ee75b81bd301ae21d90dc0149ea6ef2a`.

## Native Rust receipt acquisition
- `rust/sapphon-277` is a dependency-free native Rust source-owned receipt exporter. A separate SAPPHON-276 `inspect` subprocess first qualifies all SHA-256 checkpoint generations, journal and highwater. The exporter then binds the exact checkpoint head hash, generation and counter into a bounded receipt.
- Each receipt is persisted with `create_new`, `fsync` and parent-directory synchronization. It cannot be silently overwritten; read-only `inspect` and `compare` are separate OS-process invocations. Contradictory older and newer receipts are both retained, not reconciled.
- `tools/test_sapphon_277_signed_receipts.py` builds generations 0→1→2, exports immutable receipts at generations 1 and 2, validates readback through fresh processes, rejects stale receipt substitution, missing terminal newline, checkpoint generation modification and overwrite attempts.
- Three different source-owned Ed25519 keys sign receipt bytes, two at generation 2 and one at generation 1. All signatures validate on their own bytes. Signer replay and signature forgery are detected; the generation-1 receipt cannot qualify the generation-2 checkpoint. The signer claims are **not** authenticated independent custodians.
- SHA-256 receipt fingerprints and complete signed receipt bodies are archived; the native Rust source-owned receipt format is deterministic plain text. **The actual Ed25519 signature creation and verification occurs in the Python qualification driver**, not within the Rust exporter.
- `.github/workflows/sapphon-277-native-receipts.yml` tests and builds Rust crates 275, 276 and 277 offline, executes actual native process-restart suites, and checks both source-owned historical synthetic SAPPHON-241 complete fork-body readbacks through the SAPPHON-274 inheritance chain. Evidence JSON is retained for 30 days.

## Limits
The receipt exporter, all three signing keys, claimed custodians and detached receipt files are controlled by one GitHub owner and its hosted runner. Signed receipts show cryptographic correspondence to local keys—not independent source-controlled custody, real external authentication or a durable third-party highwater. The retained generator-1 and generation-2 receipts have differing valid highwater claims; detecting that conflict does not identify a winner. Coordinated rollback of the entire source-owned journal, receipts, anchor references and keys remains undetectable without an external trusted custody channel. File synchronization is not a test of sudden physical power failure. Both full synthetic fork histories derive from the same owner-controlled GitHub ancestry, not independently enrolled original complete SAPPHON-230 fork witnesses.

**Independently authenticated witnesses = 0; independent admission = DENY; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification gates
| Gate | Status |
|---|---|
| SAPPHON-276 final Actions and Pages | VERIFIED SUCCESS |
| Native Rust receipt exporter, 8 Rust unit tests | COMMITTED |
| Native separate-process evidence and mock Ed25519 signed conflict tests | COMMITTED |
| Hosted offline Cargo / native process / signed fork readbacks | CONFIGURED; EXECUTION TO VERIFY |
| Independent signer enrollment / durable external receipt anchoring | NOT ESTABLISHED |
| Recovery, witness admission and fork winner | HOLD |

`{{i}} · .dlw`

**Past retains both highwater receipts. Present checks each signature against the exact checkpoint bytes it claims. Future reserves. Exported evidence alone never becomes an independent witness.**
