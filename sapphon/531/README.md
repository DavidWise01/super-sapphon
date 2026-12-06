# SAPPHON-531 — Detached Historical Witness and Origin Reconstitution Challenge

**Phase CLXI · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **119/119 tests PASS** in one completed Linux Python run: 99 inherited SAPPHON-527 through SAPPHON-530 checks, plus 20 new SAPPHON-531 tests.
- `anchor531.py` implements a detached signed historical anchor, explicit predecessor binding, immutable enrolled-identity comparison, and signed nonce-bound challenge/readback.
- `test_anchor531.py` verifies surviving external history rejects origin-side reconstitution (rollback/re-enrollment), stale challenges, substituted signatures, conflicting enrollment, truncated exports, and missing predecessor.
- `full531.log` records the completed full regression run; `SHA256SUMS` authenticates package bytes.

## Architecture / scope

`DetachedWitness531` models the external operator's historically retained receipt chain. `DetachedVerifier531` enforces a separately pinned expected anchor digest and pre-enrolled witness/operator/remote/origin identities. The signed challenge binds a nonce to the exact retained anchor and original enrollment.

The witness does **not** receive the operator signing private key. The witness's signing key and evidence must actually be operated and retained by an independently administered external party for custody independence. These tests simulate those roles on one container; they are not an operational remote deployment.

## Critical adversarial finding

SAPPHON-531 rejects replacement of origin-controlled history **provided the detached witness evidence and pinned expected checkpoint survive**. If an attacker controls the witness signing key, operator enrollment key, and mutable origin pin simultaneously, the attacker can create an internally consistent substituted history. Test 20 reproduces this vulnerability. Local PASS cannot authorize RELEASE FINALITY.

## Remaining HOLD

- No separately administered remote service or institution was provisioned.
- No external credential-handling or immutable checkpoint export was witnessed.
- No live SAPPHON-521/522 original-ledger integration into the new detached-checkpoint challenge.
- No hardware power-loss or disaster recovery test.
- GitHub and GitHub Pages are publication channels, not substitutes for independent historical custody.

## Reproduce

```bash
python -m unittest test_remote527 test_outboard528 test_remote529 test_secure530 test_anchor531 -v
sha256sum -c SHA256SUMS
```

The encrypted transport tests use ephemeral test-only CA and TLS credentials. Do not deploy them.

## Next natural bound — SAPPHON-532

**Independent Host Provisioning, Custodian Handoff & Durable Third-Party Readback.** Distribute the exact detached witness checkpoint to an administrator whose credentials, historical record, and infrastructure the origin cannot alter. Require authenticated readback before finality admission, and qualify planned rotation, outage and disaster recovery under split administrative control.

**Hegemonic. Diodic. Temporal.**