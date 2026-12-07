# SAPPHON-578 — Retained Recovery Highwater Custody

**Qualification:** 18/18 new mTLS custody tests PASS, 18/18 inherited SAPPHON-577 highwater tests PASS; 36/36 selected tests PASS. Both executed with `python -W error::ResourceWarning`.

## Implemented boundary

- A separate SQLite custody journal retains the *original* operator-signed SAPPHON-577 highwater readback and an append-only series of custody-key-signed checkpoints.
- Every admission verifies the pinned origin authorization, original witness signature, full signed recovery-highwater ancestry, strictly increasing witness count, and expected prior custody tip.
- Retention and nonce consumption share a SQLite transaction. A separate mTLS handler serves nonce-bound retained-history readback with a pinned TLS certificate fingerprint and custody signing key.
- Complete deletion of the originating witness highwater is detectable against an independently *held value* of the surviving custody tip. The fixture additionally tests restart, wrong signer, stale tip, mutated bytes, and multi-checkpoint succession.

## Scope limits and HOLD

- The witness and custody service are **both administered by this local fixture**. Two databases and separate signing keys are not independent administrative custody.
- If an adversary replaces both the custody database and the verifier's pinned tip, alternate genesis remains possible. This counterexample is intentionally tested.
- Cross-database transactions, physical power-loss durability, externally retained off-host enrollment, remote deployment, and GitHub Pages hosting are **not qualified**.
- SAPPHON-578's custodian verifies the original witness's signed readback. It does not prove a second, independently operated witness.

## Reproduce

```bash
python -W error::ResourceWarning test_escrow578.py
python -W error::ResourceWarning test_highwater577.py
sha256sum -c SHA256SUMS
```

## Next bound — SAPPHON-579

Independently administered custody enrollment, immutable off-host verifier pin, and cross-authority challenge of complete local replacement. **AUTHORITY HOLD**.

*Three witnesses preserve the original. Six boundaries reconcile interruption. Nine commitments refuse reconstructed custody.*

Hegemonic. Diodic. Temporal.
