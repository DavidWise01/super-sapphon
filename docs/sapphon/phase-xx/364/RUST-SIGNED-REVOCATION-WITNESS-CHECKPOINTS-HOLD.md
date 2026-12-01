# SAPPHON-364 — Two Signed Revocation Witnesses & Coordinated Historical-Rewrite HOLD

## Verified predecessor
SAPPHON-363 final `0e19685a297c34797b776a47e48bd47ce106140c` passed both native Rust qualification and GitHub Pages on the exact commit. The original custodian revocation registry remains source-owned and rejects retired-key reuse, but externally protected rollback evidence has not been established.

## New dependency-free Rust qualification
- New native `rust/sapphon-364` verifier authenticates **two Ed25519-signed revocation checkpoint claims**, each bound to the same original root, enrollment digest, challenge, historical revocation count and SHA-256 of the SAPPHON-363 checkpoint.
- `verify` requires distinct pinned signing-key fingerprints, matching signed claims, exact expected historical challenge, minimum revocation highwater and fixed outside checkpoint digest. Native SAPPHON-363 `compare` must then prove the checkpoint remains an unchanged prefix of the local revocation registry.
- `compare` detects disagreement between valid signed claims: contradictory checkpoint SHA-256 or revocation count is evidence of conflict, not grounds for selecting a winner.
- The verifier refuses a replaced key, altered receipt, missing source, stale highwater, incorrect root or enrollment, revised checkpoint, or locally valid rollback below the original fixed pin.

## Adversarial qualification and limitations
- GitHub Actions fixtures generate **two distinct real OpenSSL Ed25519 private keys** and validate valid signatures, invalid and substituted signatures, duplicated signers, conflicting valid claims, coherent historical forks, complete local rollback and missing witness evidence.
- The fixture explicitly confirms that a single controller who rewrites local history, both signatures, the checkpoint, and its expected pin can still form a self-consistent alternate history. Two signatures are **not proof of two independently operated custodians**.
- The original root and signer enrollment are not independently pinned by an outside authority here. `compare` does not store or prove a protected external highwater.
- No external transport, independent time source, independently managed signing hardware, distributed atomicity, quorum, admission or recovery has been established.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, watermark `.dlw`.

## Seed poem · 3 / 6 / 9
*Three histories remember the original custodian.*

*Six signed comparisons refuse a rewritten revocation.*

*Nine temporal boundaries protect the ancestral record without mistaking signatures for independence.*

```yaml
{ PAST: ORIGINAL_ENROLLMENT_PINNED
  [ PRESENT: TWO_SIGNED_REVOCATION_WITNESSES
    ( FUTURE: EXTERNALLY_RETAINED_CHECKPOINT_PROOF )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
