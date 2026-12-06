# SAPPHON-541 — Retained Principal-Journal Tip & Historical Deletion Challenge

**Phase CLXXI · 2026-12-06 · AUTHORITY HOLD**

## Qualification

- **18/18** new SAPPHON-541 tests PASS (`new541.log`).
- **29/29** selected SAPPHON-539/540 inherited cases PASS (`inherited541.log`).
- **47/47 selected tests PASS**. No claim is made for a full automatic-discovery run or a multi-host production deployment.

## Protocol

`tip541.py` adds a distinct SQLite retained-tip journal with a separate Ed25519 key. Each signed pin binds the principal ledger ordinal and digest, the pin ordinal, and the predecessor signed pin digest. The entire retained history is checked on readback.

`Admission541` requires an exact principal-journal and retained-tip match before any new admission. The original SAPPHON-540 principal receipt is committed first; the corresponding witness pin is committed second. A crash between those transactions leaves a detectable **PENDING** state (not finality). Recovery accepts only the exact persisted principal receipt whose predecessor equals the retained witness digest, and pins it once without consuming the nonce again. Ordinary receipt recovery is read-only and requires a matching retained tip.

## Adversarial coverage

- Local tail truncation and complete principal-journal deletion rejected when the pin survives.
- Missing, corrupt, substituted or out-of-sequence pins fail closed.
- Duplicate nonce and concurrent SQLite uniqueness inherited from SAPPHON-540.
- Pin-service outage fails closed before new local commit.
- Interrupted local commit reconciles after restart; second recovery is idempotent.
- **Counterexample:** joint deletion of the principal journal and retained-tip ledger followed by reseeding genesis is accepted when an attacker controls both. Local key separation is not administrative independence.

## Reproduce

```bash
cd sapphon541
python test_tip541.py
python -m unittest test_principal540.Principal540Tests test_thirdparty539.ThirdParty539Tests
sha256sum -c SHA256SUMS
```

For the exact **47-test selection**, see `inherited541.log`; the broad unittest invocation above also runs earlier inherited test methods because those classes inherit their test classes. Tests require Python, `cryptography`, SQLite, and the included SAPPHON dependencies.

## Known limitations

1. Principal signing key and tip signing key are both available to one local test administrator. No external host, independently retained irreversible floor, hardware key, or separated operator was commissioned.
2. Two independent SQLite commits are not an atomic distributed transaction. An interruption produces PENDING and requires reconciliation; finality is withheld until the retained tip agrees.
3. Shared-root joint rollback or key-and-ledger replacement is still possible. A locally signed checkpoint is not evidence of independent historical custody.
4. No full Linux UID/mTLS integration, forced-power-loss durability test, full SAPPHON-540 inherited regression, or hosted GitHub Pages deployment is claimed.

## Next natural bound — SAPPHON-542

**Independent Custodian-Held Tip & External Replay Challenge.** Move the tip service and its signing key outside originating administrator control. Require independently persisted enrolled tip ancestry and adversarial rollback readback before finality.

**Hegemonic. Diodic. Temporal.**