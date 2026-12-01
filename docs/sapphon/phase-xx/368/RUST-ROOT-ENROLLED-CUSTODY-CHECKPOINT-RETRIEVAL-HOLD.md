# SAPPHON-368 — Root-Enrolled Signed Custody Acknowledgments & Protected Historical Retrieval HOLD

## Verified predecessor
SAPPHON-367 exact commit `94d5cbdcaa02d170d058964fcb32ec22438353d0`: native Rust CI and GitHub Pages both succeeded. Its source-owned finality receipt registry checks historical prefixes conditional on a caller-retained outside checkpoint SHA-256.

## New Rust boundary
- New dependency-free `rust/sapphon-368` provides a read-only `verify` CLI.
- An Ed25519-signed `SAPPHON368ENROLL` document binds the original root, original SAPPHON-367 enrollment, both finality witness-signing identities, two distinct custodian signing identities, a challenge, historical checkpoint digest and minimum record highwater.
- The enrollment authority's public-key SHA-256 and the exact enrollment-document SHA-256 are separately pinned by the caller. Replacing the document under the same authority signature cannot pass an unchanged original enrollment digest.
- Two genuine Ed25519-signed `SAPPHON368CUSTODY` receipts must agree on enrolled custodians, challenge, record highwater, original checkpoint digest, exact frozen enrollment and original root. Each is checked against its original caller-supplied public-key pin.
- Native SAPPHON-367 `compare` must confirm that the historical checkpoint remains an unchanged source-owned prefix. The verifier does not mutate the source custody evidence or grant recovery or admission.
- The test suite rejects conflicting signed claims, stale highwater, missing file, invalid signature, substituted key, different claimed root or enrollment, full rollback and a coherent rewritten history against the unchanged outside checkpoint.

## Explicit limitations
- The trusted enrollment-signing key in the fixture is newly generated and operated by the same process as both custodian keys, the registry and the supposed outside checkpoint. A signature from this key does not itself establish a trusted external enrollment authority.
- All evidence is read from **local file paths**, not from independently authenticated network endpoints or outside retention hardware. No historical remote retrieval, independent administrator, protected monotonic counter or cross-host transaction has been demonstrated.
- A coordinated attacker able to rewrite the local history, checkpoint, enrollment document, enrollment pin and both custody receipts can produce an alternative internally consistent world. The adversarial suite demonstrates this limitation.
- SAPPHON-367 retains historical signed receipt hashes, not all original signatures; a hash-only historical audit cannot revalidate every original signature.
- No unverified signer receives authority: `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories retain the original finality.*

*Six authenticated comparisons confront competing custody.*

*Nine temporal boundaries preserve inherited evidence without mistaking local pins for an independent past.*

```yaml
{ PAST: SIGNED_FINALITY_HISTORY_PINNED
  [ PRESENT: ROOT_ENROLLED_CUSTODY_ACKNOWLEDGMENTS
    ( FUTURE: INDEPENDENT_HISTORICAL_RETRIEVAL )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
