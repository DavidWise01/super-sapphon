# SAPPHON-534 — Externally Pinned Consumption Tip & Receipt Recovery

Phase CLXIV | 2026-12-06 | AUTHORITY HOLD

## Qualification

**68/68 focused local Python tests PASS**: 20 inherited SAPPHON-531 witness, 14 inherited SAPPHON-532 handoff, 16 inherited SAPPHON-533 nonce registry, 18 new SAPPHON-534 external tip / recovery tests. Test record: `tests534.log`.

## New boundary

- `ExternalTip534` stores independently signed (but locally administered) ordered consumption-tip certificates in a **second SQLite file** under a distinct key. Each external receipt validates the exact original signed consumption certificate, ordinal, predecessor and frozen handoff identity.
- `AnchoredCustodian534` compares local consumed count/tip and the external retained head **before every new challenge** and after pinning the new consumption receipt. A local rollback or remote pin truncation fails closed as long as the other record survives.
- If a process stops after local commit but before external pin, admissions HOLD. An explicit `reconcile_pending` operation may anchor **exactly one** original signed, unpinned receipt when its predecessor agrees with the external head. It cannot generate replacement consumption history. A special recovery open mode must be used for the pending state; normal startup rejects it.
- `recovery_readback` verifies a **fresh, origin-signed recovery challenge**, fetches an existing signed receipt, and replies with the original certificate bound to that challenge, the handoff identity and current external pin. Recovery does not mutate the nonce-consumption registry and never consumes the original nonce again. A repeated recovery challenge is not itself durably consumed; fresh client nonces are required to prevent stale-response substitution.

## Fail-closed limitations

1. **No independent administration:** both SQLite files and all signing keys remain accessible to a shared local administrator. Test 18 demonstrates deleting both histories restores an apparently valid empty state. AUTHORITY HOLD.
2. A local commit followed by an external pin is two transactions, not distributed atomicity. Interruptions leave HOLD until explicit reconciliation. No hardware power-loss durability is asserted.
3. This phase is an in-process reference, not a remote mTLS service; it does not integrate 521/522 original live custody or previous multi-UID services end to end.
4. The external pin store is append-only by protocol, not physically immutable. Independent retention and protected enrollment are needed for a finality claim.
5. Concurrent adversarial writers across processes and independent hosts are outside the 534 focused run; the external SQLite pin uses `BEGIN IMMEDIATE` and audit within the transaction.

## Run

```sh
cd sapphon534
python -m unittest test_anchor531.Anchor531Tests test_handoff532.Handoff532Tests test_nonce533.Consumption533Tests test_external534.External534Tests -v
sha256sum -c SHA256SUMS
```

## Next — SAPPHON-535

Separately administered pin signing and credential custody, durable signed enrollment of initial consumed floor, remote authenticated readback, and multi-writer crash qualification. No authority promotion unless complete origin + remote readback are demonstrated.

**Hegemonic. Diodic. Temporal.**