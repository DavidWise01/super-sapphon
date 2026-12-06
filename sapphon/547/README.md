# SAPPHON-547 — Live mTLS Remote Epoch Consumption & Cross-Session Recovery

**Phase CLXXVII · December 6, 2026 · AUTHORITY HOLD**

## Verified local qualification

- **63/63 selected tests PASS**: 17 new `Live547Tests` and 46 inherited SAPPHON-546/545/544 selected tests (`selected547.log`).
- The new mTLS service **consumes and persists** an original SAPPHON-545 triple-signed transition certificate. SAPPHON-546 only read the frozen remote floor; SAPPHON-547 advances an independently signed remote epoch-state response.
- A remote SQLite ledger under a service-signing key preserves ordinal, predecessor, exact canonical certificate and SHA-256 tip. Each transition is validated inside one `BEGIN IMMEDIATE` transaction **before commit**, including whole-history duplicate nonce and reused witness-key checks.
- The origin commits its signed transition and local consumed-nonce record atomically, the local retained tip commits separately, and remote mTLS consumption follows. A crash after local commits may leave the remote exactly one epoch behind, and `recover_remote_one()` submits the **exact saved certificate** to reconcile. The original nonce is never consumed a second time. Remote epoch readback is nonce-bound and independently signed.
- Tests exercise two epochs, duplicate nonce across epochs, duplicate remote certificate, bad host/key, remote unavailability, local and remote history rollback, tampered signed records, one interrupted remote publish, idempotent recovery, and process-equivalent service restart (reopening the database).

## Security boundaries — HOLD

1. **Not independently administered.** Both TLS endpoints and all SQLite histories are created by one local test administrator. The remote TLS endpoint is exercised in a separate server **thread**, not a different host. No claim of production or distinct administrative control is made.
2. **Not distributed atomicity.** Local commit and remote commit occur in separate transactions. If remote admission times out after it commits, explicit signed readback is required before deciding whether to recover; no new rotation is issued automatically.
3. **Shared-root joint replacement remains possible.** A privileged actor may erase both sides and replace enrollment/public keys to construct a new genesis. Test 15 demonstrates that negative result. No externally retained highwater or independent signing-key custody exists.
4. **Frozen SAPPHON-544 genesis witness remains separate.** The SAPPHON-547 remote epoch ledger advances the succession key state, but it does not rewrite the original historical-floor enrollment. Its remote signing key is not itself rotated.
5. **No crash-consistent multi-host proof.** The tests do not include genuine host power loss, Byzantine consensus, cross-host simultaneous writers, independent external administration, or GitHub Pages runtime verification.
6. **Inherited suite selection is explicit.** `run547.py` selects the 46 previously qualified tests and 17 new cases. It is not equivalent to an unrestricted discovery of all inherited test classes.

## Run

In an isolated Python 3 environment with `cryptography` available:

```bash
python run547.py
sha256sum -c SHA256SUMS
```

The local mTLS tests generate temporary certificates, establish loopback TLS with client certificate requirements, and use real SQLite commits.

## Next — SAPPHON-548

**Remote Witness Credential Succession & Independently Retained Epoch Highwater**: require remote service signing-key rotation with independently held immutable enrollment, and an authenticated out-of-host checkpoint that survives complete originating administrator replacement. Preserve HOLD until separately administered evidence is obtained.

**Hegemonic. Diodic. Temporal.**