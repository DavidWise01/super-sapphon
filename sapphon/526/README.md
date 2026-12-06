# SAPPHON-526 — Fourth-Ledger Custodian and Coordinated Rollback Challenge

**Phase CLVI · December 6, 2026 · AUTHORITY HOLD**

## Observed qualification

- **26/26 PASS** in a single local Linux-root integration run (`tests526.log`).
- 18 inherited SAPPHON-525 cases adapted to four-ledger operation, and eight 526-focused cases.
- Separate operating system UIDs for protected pin (65522), checkpoint (65523), historical witness (65524), and custodian (65525). Highwater test caller UID 65521.
- A fourth signed SQLite ledger retains the exact original SAPPHON-525 historical acknowledgment and its digest. The custodian serves nonce-bound signed tip readbacks. The pin service refuses admissions when its observed retained sequence/tip differs.
- Prior SAPPHON-525 vulnerability — simultaneous rollback of pin, checkpoint, historical witness — becomes HOLD **when the custodian survives**.
- The full four-ledger rollback test reproduces an undetected rollback to genesis. That is a deliberately demonstrated vulnerability, **not evidence of finality**.

## Crash/recovery boundary

When the custodian is one receipt behind a surviving SAPPHON-525 witness, an explicit recover operation can re-acquire the original historical signed receipt via a fresh nonce and retain the exact bytes. This does not invent a new historical completion. Further divergences HOLD.

## Security and authority boundary

1. Custodian and other authorities operate under the **same Linux root administrator**; distinct UIDs are not distinct administrative custody.
2. The local root operator can jointly erase or replace all four SQLite ledgers, enrolled keys, and policy. No independent off-host witness or externally retained historical anchor is proven.
3. The new process suite does **not** integrate live SAPPHON-521/522 publication, source and witness reservation databases end-to-end.
4. Sequential source reads are not a distributed atomic snapshot. Protected sidecar completion is not an atomic mutation of the original reservation database.
5. No physical durability/power-loss qualification, native Rust port, production deployment, or external Pages readback is claimed.

**RELEASE FINALITY: HOLD.**

## Reproduce

```sh
python -m unittest test_custodian526.CrossUid526Tests -v
sha256sum -c SHA256SUMS
```

Run the integration tests only in an isolated root-capable Linux environment; they create and switch among test UIDs.

## Next: SAPPHON-527

Move the fourth-ledger custodian to an independently administered machine/account and require an authenticated externally frozen historical checkpoint before admission. Then qualify transport failures, key substitution, cert expiration, and upstream source readback with a separately maintained authority.

**Hegemonic. Diodic. Temporal.**