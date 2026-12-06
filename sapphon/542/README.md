# SAPPHON-542 — Externally Pinned Consumption Tip & Local History Replacement

**Phase CLXXII · December 6, 2026 · AUTHORITY HOLD**

## Qualification

**59/59 selected Python tests PASS** under the local reference harness:
- 18 SAPPHON-541 retained-tip tests (`inherited541.log`)
- 15 SAPPHON-540 principal-journal tests (`inherited540.log`)
- 14 SAPPHON-539 third-party trust-anchor tests (`inherited539.log`)
- 12 new SAPPHON-542 local external-floor tests (`new542.log`)

`external542.py` introduces an append-only, Ed25519-signed external floor journal, with a distinct signing key and SQLite storage path. It retains the exact validated SAPPHON-541 pin ordinal, journal digest and tip digest. Each certificate includes a predecessor digest, and each read checks all earlier records. New external records are admitted only in ordinal order, and idempotent replay returns the original signed certificate.

`Admission542` requires matching local and external tips before new commits and receipt recovery. An interruption after the local pin but before external recording is marked PENDING; an explicit recovery compares the original retained local pin against the original external predecessor and records that exact observed state without replaying the original nonce.

## Adversarial evidence

- Full local principal journal deletion **rejected when external floor survives**.
- Local pin deletion **rejected when external floor survives**.
- Wrong witness key, external journal modification, nonce replay **rejected**.
- Crash boundary after local pin can be reconciled, with restart readback and idempotence tested.
- **Counterexample:** shared-root deletion of *all three* ledgers followed by fresh genesis produces a matching but historically false view. The test reproduces this explicitly. This is a negative security result, not proof of finality.

## Scope and limitations

- **No independently administered remote witness** is deployed. The external floor is a *local reference*, despite its name. Its database and signing key are under the same test administrator.
- There is no cross-host authentication, encrypted transport, distributed atomic commit, hardware power-loss or external storage retention test in SAPPHON-542.
- The local pin-to-external floor gap is recoverable for one exact observed transfer; this is not a general distributed transaction or finality mechanism.
- Concurrent independent processes are not qualified by the new tests. Use the qualified local serialized admission arrangement only.
- This focused regression is not a claim that every historical test since SAPPHON-484 ran anew.
- GitHub publication and Pages hosting are separately evaluated; source publication does not prove deployment.

## Reproduce

Run from the extracted directory with Python 3 and `cryptography`:

```sh
python test_thirdparty539.py
python test_principal540.py
python test_tip541.py
python test_external542.py
sha256sum -c SHA256SUMS
```

## Next natural bound — SAPPHON-543

Remote witness with independently provisioned signing credentials, authenticated readback, persistent monotonic highwater, and direct challenge after full local administrator compromise. Preserve HOLD until separate administrative control and historical survival are demonstrated.

**Hegemonic. Diodic. Temporal.**