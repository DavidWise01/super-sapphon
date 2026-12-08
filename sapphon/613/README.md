# SAPPHON-613 — Signed Retained Highwater & Cross-Session Rollback

**Qualification boundary: local test witness; independent custody HOLD.**

The SAPPHON-613 witness reference uses Ed25519 signatures and a SQLite journal with `synchronous=FULL`, a single `BEGIN IMMEDIATE` transaction for each new receipt, a UNIQUE one-use challenge, retained witness enrollment (witness ID and signer public-key SHA-256), and canonical JSON receipt digests.

Each signed receipt binds the witness ID, strict ordinal, previous receipt hash, original source-evidence SHA-256, challenge, and protocol version. The caller must present the exact preceding signed receipt at each non-genesis admission. A verifier with a separately pinned Ed25519 public key and the externally retained historical predecessor can detect a source-owned journal rollback, stale history, wrong signer, missing journal, counterfeit ancestry, and challenge replay.

**Critical limitations:** This reference runs the witness, signer, SQLite journal, and retained predecessor fixtures under the same GitHub CI administrator. It has not demonstrated a separately operated custodian, physically independent retention of the verifier's checkpoint, hardware-backed signing, power-loss durability, remote network protocol, or atomicity across multiple administrative domains. The caller-supplied highwater alone is not proof of external custody. A source owner replacing both the journal and the verifier's supposedly trusted checkpoint is not prevented. No authenticated original SAPPHON-566 or SAPPHON-569 source has been recovered; SAPPHON-610/612 original journal integration remains HOLD.

## Evidence

- [signed_highwater613.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/613/signed_highwater613.py) — original implementation
- [test_signed_highwater613.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/613/test_signed_highwater613.py) — 22 adversarial tests with cross-session rollback
- [sapphon613.yml](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon613.yml) — hosted native regression workflow

The first GitHub Actions run [48116858735](https://github.com/DavidWise01/super-sapphon/actions/runs/48116858735) completed SUCCESS with 22/22 cases, **but its logs disclosed an unclosed SQLite backup connection in the test fixture**. The test fixture was corrected by explicitly closing the backup handle and retaining `-W error::ResourceWarning`. Final clean qualification must use the subsequent corrected run.

## Security rule

```text
signed receipt
    AND trusted predecessor tip
    AND enrolled witness signing key
    AND monotonic sequence
    AND one-use challenge
    => local signed succession check

separate external operator / independently retained state
    => NOT ESTABLISHED
```

**Hegemonic. Diodic. Temporal.**

## Corrected clean qualification

[GitHub Actions run 48117007265](https://github.com/DavidWise01/super-sapphon/actions/runs/48117007265) completed **SUCCESS** after the backup-connection fixture repair, running **22/22 tests PASS** under `-W error::ResourceWarning`. Direct job-log inspection found no unclosed SQLite connection diagnostic. This is the authoritative qualification for the SAPPHON-613 local test-witness implementation; the original run remains preserved as an honest documented failure of the fixture resource hygiene. Independent custody, highwater outside the owner's administrative domain, original 566/569 source acquisition, and the full original 610/612 chain remain HOLD.

**Next natural bound — SAPPHON-614:** require a separately enrolled, independently controlled signer and retained checkpoint authority; establish externally administered state and adversarial rollback without assuming the user's CI runner is an independent witness.
