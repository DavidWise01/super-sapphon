# SAPPHON-527 — Fifth Historical Checkpoint and Coordinated Rollback Challenge

**Phase CLVII · 2026-12-06 · AUTHORITY HOLD**

## Observed qualification

- **34/34 PASS** in one local Linux-root integration run (`tests527.log`): 26 inherited and adapted SAPPHON-526 cases plus eight 527-focused cases.
- Protected service identities: pin UID 65522, checkpoint UID 65523, historical UID 65524, custodian UID 65525, fifth checkpoint UID 65526; highwater client UID 65521.
- Fifth service retains the original signed SAPPHON-526 custodian acknowledgment in a separate signed SQLite chain with nonce-bound tip readback and exact signed acknowledgement replay.
- Live pin admission refuses an inconsistent or missing external tip. Joint rollback of the first **four** local ledgers returns HOLD if the fifth retains its prior history.
- A fresh nonce challenge obtains exact original custodian readback for a single interrupted fourth-to-fifth transfer, without synthesizing a historical record.
- **The test deliberately proves that rollback of ALL FIVE ledgers to genesis escapes detection under shared-root control.** This is a reproduced vulnerability, not external finality.

## Proven vs unproven

The fifth authority is a separate local Linux UID and private signing key. It is **not** a separately administered host or account; the same root administrator controls all five SQLite files, keys, process lifecycles, and local enrollment. SO_PEERCRED authenticates local UIDs, not independent governance. A jointly replaced five-ledger history or new enrollment is not ruled out. No remote TLS/mTLS deployment, remote hardware anchoring, independently protected historical storage, out-of-band certificate pinning, power-loss qualification, complete SAPPHON-521/522 original source readback integration, or native Rust port has been performed.

Source reservation completion remains a sidecar, not a distributed atomic mutation of the original reservation database. **RELEASE FINALITY: HOLD.**

## Reproduce

Run only within an isolated Linux root-capable test environment with Python and `cryptography`:

```sh
python -m unittest test_remote527.CrossUid527Tests -v
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-528

Deploy checkpoint authority under a different administrator on a distinct host/account. Pin its signing identity independently and enforce authenticated remote transport, immutable historical retention, fail-closed outage and key-substitution checks. Exercise all-five local rollback while the remote history survives, as well as independent source acquisition.

**Hegemonic. Diodic. Temporal.**