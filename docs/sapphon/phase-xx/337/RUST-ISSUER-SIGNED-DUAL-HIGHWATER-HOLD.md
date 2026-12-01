# SAPPHON-337 — Issuer-Signed Frozen Dual Highwater, Cross-Session Replay & Coordinated Re-Pinning HOLD

## Predecessor
SAPPHON-336 final commit `20f725844786f6eb0cb97e018599673e3dd457bf`, native Rust CI [46567858757](https://github.com/DavidWise01/super-sapphon/actions/runs/46567858757) SUCCESS and Pages [46567857262](https://github.com/DavidWise01/super-sapphon/actions/runs/46567857262) SUCCESS.

## Native Rust stage
- New dependency-free Rust `rust/sapphon-337` issues genuine Ed25519 signature challenges binding exact bytes of the original SAPPHON-336 dual-historical checkpoint, current source-owned SAPPHON-315 issuer key and caller-pinned original SAPPHON-337 replay ledger head.
- `issue <issuer_pub> <frozen_checkpoint336> <expected_head337> <nonce64> stdout` produces a two-line canonical SHA-256-self-hashed challenge. Its issuer signs the bytes with OpenSSL Ed25519.
- `consume <registry337> <expected_head337> <issuer_pub> <pinned_issuer_sha256> <frozen_checkpoint336> <pinned_checkpoint_sha256> <nonce64> <challenge> <signature> <rust336> <issuer_cp327> <rust327> <rust315> <issuer_registry> <issuer_current_tip> <rust334> <minority_registry> <minority_current_tip>` acquires an advisory file lock, checks a bounded 1,024-receipt SHA-256 ancestry ledger and unique nonce, rejects a stale expected head and changed pinned issuer/key reference, checks exact canonical bytes and genuine Ed25519 signature, invokes SAPPHON-336 original issuer-and-minority highwater `verify` and native SAPPHON-315 current issuer `authorize`. Only then it durably appends and fsyncs a receipt.
- `audit`, `capture`, and `readback` expose caller-retained signed challenge highwater. Previous SAPPHON-335 and 334 tools remain independently callable, and phase 337 is not an enforced universal gate.

## Adversarial qualification
- The end-to-end regression extends SAPPHON-336's genuine Ed25519 issuer A→B dual-signed rotation and issuer-signed minority challenges.
- A signs a Phase-337 dual-highwater challenge while the original issuer and minority are frozen; B signs a new Phase-337 challenge after lawful rotation and signed minority extension. Both signed challenges bind the **same original frozen SAPPHON-336 checkpoint**, not a regenerated current one.
- Rejects replayed nonce, stale Phase-337 ledger head, invalid Ed25519 signature, current issuer public-key substitution, caller-held checkpoint digest replacement, retired issuer A, stale minority current-tip anchor and altered original dual-history ancestry.
- A coordinated hostile replacement of both issuer and minority source-owned histories cannot pass the old original SAPPHON-336 checkpoint. A controller able to substitute all histories, original checkpoints, signed challenge registry and locally held trust pins can regenerate an internally consistent, cryptographically signed yet non-authoritative world. The distinction remains unambiguous.
- Historical SAPPHON-329 signed-challenge rows in the inherited regression are **synthetic SHA-256-valid structural fixtures**. Actual key-rotation and Phase-335/337 challenge Ed25519 signatures are genuine; no independent remote witness signs the old historical rows.

## Security boundaries
- Repeated local references and real key signatures do not authenticate the issuer organization's independence. Caller-held anchors are not actually retained by an outside custodian.
- Neither SAPPHON-315 nor SAPPHON-334 nor SAPPHON-336 is a globally atomic snapshot. SAPPHON-337's advisory file lock synchronizes only its own cooperative local writers; cross-process trust anchors remain mutable by a controller with filesystem authority.
- No independent witnesses, quorum, admission, winner, settlement, or recovery. Every valid result reports `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

Past retains a single dual-historical reference. Present signs every challenge against its exact unchanged bytes. Future requires independent external custody before sovereign admission.
