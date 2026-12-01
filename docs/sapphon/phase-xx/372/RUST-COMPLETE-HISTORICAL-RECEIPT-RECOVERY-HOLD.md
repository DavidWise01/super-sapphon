# SAPPHON-372 — Complete Historical Signed Receipt Recovery & Independent Custody HOLD

## Verified predecessor
SAPPHON-371 final commit `593a6df6c83094fac2ba8123947078992023e1a3`: native Rust CI and GitHub Pages both passed. Its compact local SHA-256 chain retains historical signed receipt digests but not complete Ed25519 evidence.

## New native Rust boundary
- New dependency-free `rust/sapphon-372` read-only `verify` CLI accepts SAPPHON-371 history, original historical checkpoint, **caller-held original SHA-256 pin**, frozen root/enrollment and both custodian key fingerprints, SAPPHON-371 native binary, local archive directory and minimum retained highwater.
- The historical archive uses deterministic file names for each epoch: `000001.a.receipt`, `000001.a.sig`, `000001.a.pub`, and corresponding `b` files. Complete bytes are preserved and checked against each immutable-format SAPPHON-371 recorded receipt hash.
- A fresh invocation verifies the exact canonical historical SAPPHON-370 finality document, Ed25519 signature and original pinned public-key identity **for every archived epoch**, not just the latest comparison.
- Native SAPPHON-371 `audit` validates the complete local SHA-256 row ancestry, and `compare` verifies the original pinned checkpoint survived as the unchanged prefix.
- Any missing original receipt, missing or corrupted Ed25519 signature, substituted public key, changed signed context, noncanonical claim, false original pin, incomplete highwater, source-owned rollback, or coherent historical rewrite is rejected.

## Adversarial evidence and limits
- GitHub Actions creates two locally owned Ed25519 custodian keys and two consecutive signed epochs, and validates that all four signatures can be checked afresh from the retained archive.
- The suite mutates the original archived bytes, removes a historical signature, substitutes a key, performs rollback and coherent rehashing, and tests coordinated replacement of the local history, archive and expected pin.
- Full coordinated replacement remains possible when one controller holds all source files and both custodian signing keys. Fixing the original outside pin catches such rewrite; replacing that pin alongside the evidence removes the independent reference.
- The archive is a **local test directory**, not remote independently managed custody. Rust invokes the installed `openssl` and `sha256sum` executables. Cross-process file snapshots are not atomic and machine-level archive permissions cannot prove immutability.
- This phase closes the previous **hash-only historical signature readback gap**, but does not establish independent retention, custodian organizational separation, remote receipt availability, protected hardware highwater, quorum, admission or recovery authorization.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories preserve the evidence of their origin.*

*Six signed inheritances confront every competing claim.*

*Nine temporal boundaries retain the original past without granting unverified recovery authority.*

```yaml
{ PAST: ORIGINAL_CUSTODY_PINNED
  [ PRESENT: COMPLETE_HISTORICAL_ED25519_REVERIFICATION
    ( FUTURE: EXTERNALLY_RETAINED_RECEIPTS )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
