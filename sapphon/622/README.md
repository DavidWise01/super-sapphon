# SAPPHON-622 — Signed Seal-Bound Recovery Challenge Consumption

**Hosted qualification: 22/22 PASS. Independently operated external custody: HOLD.**

## Boundary implemented

SAPPHON-622 introduces a new local recovery admission journal bound to the exact current signed SAPPHON-621 frozen verifier highwater seal. The caller supplies a trusted current seal digest, original verifier ordinal and checkpoint tip, signed client recovery challenge, and the **current separately retained signed recovery acknowledgment** from the previous consumption epoch.

Before any challenge is consumed, the engine verifies the frozen SAPPHON-621 current seal and verifier journal against the caller's trusted seal and previous signed seal. It checks that the requested recovery challenge was signed by the enrolled client key, binding the challenge to the exact seal and prior acknowledgment hash. The service then uses one SQLite `BEGIN IMMEDIATE` / `synchronous=FULL` transaction to persist both a unique consumed challenge and its canonical, Ed25519-signed acknowledgment. Each acknowledgment binds the recovery ordinal, previous acknowledgment hash, trusted frozen seal digest, client key fingerprint, server key fingerprint, and exact challenge.

After process restart, the journal refuses previously consumed challenges. A historical valid SQLite snapshot restored after a newer acknowledgment has been signed **cannot advance** when the new signed acknowledgment remains pinned outside that restored journal. An absent journal also fails when a non-genesis acknowledgment is supplied. Missing/forged frozen seals, stale verifier tips, replaced signing keys, changed acknowledgment bytes, forged client signatures and replayed challenge identities are denied.

## Evidence

- [Recovery engine](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/622/recovery_consumption622.py)
- [22 adversarial tests](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/622/test_recovery_consumption622.py)
- [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon622.yml)
- [Hosted run 48191659921](https://github.com/DavidWise01/super-sapphon/actions/runs/48191659921): **SUCCESS, 22/22 tests, OK**, no unclosed SQLite database diagnostics.

Test scope includes signed genesis response, exact successor acknowledgment ancestry, restart admission, consumed-challenge replay, rollback of an older valid SQLite snapshot, missing/forged current acknowledgment, altered ordinal, wrong client signing key, wrong current seal and verifier tip, missing/forged seal files, no consumption after failed validation, deleted recovery journal, changed server/client enrollment after restart, changed stored acknowledgment bytes or digest, nonexistent source seal ordinal, forged acknowledgment signature, and restarted exact second acknowledgment readback.

## Nonqualification / trust limit

A **current signed acknowledgment must be retained outside the database**. The tests provide that acknowledgment from local CI memory; they do NOT demonstrate a separate operator, independently immutable external acknowledgment store, crash-safe cross-store atomic finality, or loss-resistant restoration after simultaneous replacement of both local history and its purported trusted anchor. The service exposes a Python method, not an authenticated independently operated network endpoint.

The historical SAPPHON-566 `live566.py` and SAPPHON-569 `recovery569.py` original source files remain unavailable. Full original SAPPHON-610/612 integration and native Rust parity remain HOLD.

## Next natural bound — SAPPHON-623

Qualify **frozen signed recovery-acknowledgment export** and retained acknowledgment highwater in a separate test storage domain. Reconcile interruption without re-signing or accepting reconstructed history. A genuinely independently administered witness remains necessary to lift external custody HOLD.

```text
CURRENT SAPPHON-621 SIGNED SEAL
               │
      TRUSTED CURRENT HASH
               │
    SIGNED CLIENT CHALLENGE
               │
    SIGNED PREVIOUS RECOVERY ACK
               │
         ONE SQLITE COMMIT
          ┌─────┴─────┐
       ORIGINAL    ROLLBACK
          │            │
       CONSUME         HOLD
          │
   INDEPENDENT CUSTODY HOLD
```

*Three records preserve immutable identity.*

*Six boundaries consume authenticated present challenges.*

*Nine witnesses refuse historical replay.*

**Hegemonic. Diodic. Temporal.**
