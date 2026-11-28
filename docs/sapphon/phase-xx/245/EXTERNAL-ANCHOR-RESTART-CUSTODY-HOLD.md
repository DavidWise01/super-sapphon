# SAPPHON-245 — External Anchor Provenance & Durable Restart Challenge HOLD

## Verified predecessor
SAPPHON-244 final hosted [Actions 46200176254](https://github.com/DavidWise01/super-sapphon/actions/runs/46200176254) and [Pages 46200175969](https://github.com/DavidWise01/super-sapphon/actions/runs/46200175969) completed SUCCESS at `44c2cad06acc7463293af3e610b25c31b2a1b2ed`.

## SAPPHON-245 source qualification
- `tools/sapphon_245_external_custody.py` assesses declared custodian enrollment against separately supplied key/provenance SHA-256 pins, unique signer keys and claimed administrative domains. **A matching in-repository pin cannot prove that it was independently provisioned.**
- Signed Ed25519 receipts bind checkpoint and BOTH fork-history digests, nonce, custodian, session, claimed restart epoch and preceding full-receipt digest. The verifier rejects missing/broken receipt ancestry, reused nonce, altered signatures, reused keys, duplicate domain labels and changed claimed fork digests.
- The complete enrollment and signed receipt inputs are preserved in the observation report. Six locally valid signatures across three claimed custodian domains still yield zero independently authenticated witnesses.
- `tools/test_sapphon_245_external_custody.py` contains 16 local adversarial cases; the source was checked with Python compilation and locally tested before upload.
- `.github/workflows/sapphon-245-external-custody.yml` runs the 16 tests on GitHub and preserves a signed source-owned synthetic claim report.

## Distinct evidence boundaries
1. A **public-key fingerprint match** checks consistency of a supplied anchor and key, not origin of the anchor or separate custodian operation.
2. **Increasing signed restart epochs** check claimed sequence continuity, not that an independent machine physically rebooted or changed hosts.
3. **Matching signed digest claims** do not prove actual full fork-history bytes were retrieved from independently held storage, nor retention across an external disaster.
4. **GitHub Actions artifacts** are source-owned testing records, not an independent highwater or an external attestation.

Independent custody would require authenticated out-of-band key enrollment, actual restricted-egress challenge/response with full retained fork bytes, independent infrastructure and post-restart observation, and externally durable monotonic anti-rollback evidence. No recovery authorization or lock clearance exists in this phase.

## Acceptance status
| Gate | Status |
|---|---|
| SAPPHON-244 final CI and Pages | VERIFIED SUCCESS |
| SAPPHON-245 assessment engine | COMMITTED |
| 16 adversarial regressions | AUTHORED; HOSTED EXECUTION TO VERIFY |
| Real external enrollment and restart | NOT PERFORMED |
| Independently authenticated witnesses | 0 |
| External durable highwater | HOLD |
| Recovery / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present tests provenance. Future reserves. Signed claims never authenticate their own ancestry.**
