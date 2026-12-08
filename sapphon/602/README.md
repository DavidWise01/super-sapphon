# SAPPHON-602 — Original Dual-Witness Readback After Lost Acknowledgment

**AUTHORITY HOLD.** The SAPPHON-602 implementation and fourteen native integration/adversarial test cases are committed to GitHub, but they **have not been executed against the entire inherited SAPPHON dependency chain in this turn**. Independent witness operation and hosted GitHub Pages have not been established.

## Boundary

SAPPHON-601 consumes a verifier-signed readback challenge exactly once, retaining the signed response and nonce in the same witness SQLite transaction. If the response delivery fails **after** commit, attempting `readback` again MUST refuse the consumed challenge. SAPPHON-602 instead retrieves the **exact original signed witness response** using a separate verifier-signed *read-only recovery probe*. No new `readback601` row or witness successor is created.

Each recovery probe binds its own fresh nonce, the entire original signed SAPPHON-601 query digest, the witness identity, the original witness tip, the **externally retained predecessor transcript tip**, and the trust enrollment digest. The original query must independently validate under the enrolled verifier key. The witness signing key must match the enrolled witness public key. The source and verifier's enrolled keys and historical highwaters are not learned from the mutable journal.

`recover_committed602` opens the witness SQLite file using `mode=ro`, requires exactly one committed transcript successor above the caller's retained predecessor, verifies the exact canonical original request bytes, invokes the existing historical SAPPHON-600 witness audit and SAPPHON-601 transcript audit, authenticates the original signed SAPPHON-598 acceptance preserved in the witness journal, then returns the exact original signed response and original source certificate unchanged. Only the new ephemeral recovery envelope is freshly signed. That envelope is *not* a replacement certificate and its fresh nonce is not durably consumed.

`verify_recovery602` verifies the original response, witness recovery envelope, enrolled verifier query signatures, original source highwater, witness highwater, and retained transcript predecessor. `verify_dual_recovery602` requires both independently enrolled witness identities and keys, both signed recovered responses, original source byte identity and predecessor trust pins. It reuses the SAPPHON-601 parity verifier and explicitly returns `independent_custody_qualified: false`.

## Test specification

`test_reconcile602.py` specifies **14 dedicated cases**: exact original signed bytes; valid dual historical recovery; read-only no-new-consumption; new probes yielding same original; stale transcript predecessor; altered original query digest; foreign recovery signature; deleted transcript; substituted original response; substituted original witness source; missing second witness; changed source highwater; forged recovered response; and fresh witness restart followed by original recovery.

The test fixture derives from the original SAPPHON-601 integration fixture, ultimately anchored in SAPPHON-598's original SQLite acceptance test sequence. The `prepared602` fixture deliberately avoids shadowing the predecessor `prepared` method.

### Run

```bash
# Configure PYTHONPATH for all native SAPPHON directories
# 492, 574, 584, 585, 588, 589, 590, 591, 592, 593, 594,
# 595, 596, 597, 598, 600, 601 and 602; install cryptography
python sapphon/602/test_reconcile602.py
```

**Qualification status:** 14 test cases authored, **execution not verified**. Prior SAPPHON-600 local 15/15 checks cannot be attributed to SAPPHON-602.

## Remaining HOLD conditions

1. The reference witnesses and recovery-signing keys are locally provisioned. Independent administration, offsite historical retention, mutually authenticated remote transport, physical host separation and secure key custody are unverified.
2. Caller-supplied highwater is meaningful only if separately authenticated and retained. Rolling back both the database and its claimed retained tips defeats local rejection.
3. This phase resolves **documentary readback after a committed one-use response**. It does not durably consume the new read-only recovery probe or provide anti-replay semantics for that probe.
4. A local read-only SQLite snapshot is not a remote external witness, hardware durability qualification or distributed atomic transaction.
5. Exactly one unacknowledged successor is required. Missing, multiple or conflicting successors cause HOLD; original records are never reconstructed or silently repaired.

## Next natural bound — SAPPHON-603

**Independent External Highwater Acceptance for Both Recovered Witness Responses.** Add an explicit signed external verifier admission record that atomically binds each original SAPPHON-601 response digest to its witness-specific predecessor transcript highwater, source root, and dual-witness agreement. Demonstrate retained rejection of truncation and conflicting restarts before any finality release.

\[ \boxed{\mathrm{FINALITY} \Rightarrow \mathrm{ORIGINAL} \land \mathrm{SIGNED\ SUCCESSION} \land \mathrm{INDEPENDENT\ CUSTODY}} \]
