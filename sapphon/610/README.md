# SAPPHON-610 — Enrolled Checkpoint Witness & Signed Readback Challenges

**AUTHORITY HOLD.** A separately enrolled checkpoint signing key and a durable challenge-consumption journal have been implemented. Their execution and independent physical administration are not yet verified. Do not infer independent custody from local key or file separation.

## Scope

SAPPHON-609 retains exact SAPPHON-607 and 608 signed recovery evidence. SAPPHON-610 adds a **separate witness protocol** that accepts an enrolled SAPPHON-609 signed receipt and replies to a fresh verifier-signed readback challenge.

The challenge binds a unique nonce, previous signed SAPPHON-610 witness highwater, previous retained SAPPHON-609 custody tip, original SAPPHON-607 acquisition tip, digest of the exact SAPPHON-609 checkpoint, and enrollment digest. The response binds these values, original checkpoint-byte SHA-256, witness ordinal, and a new witness-signed tip.

The witness signer must have a public key different from the enrolled SAPPHON-609 custody signer, SAPPHON-607 acquisition signer and verifier. These distinct **cryptographic roles** do not prove independent operation. The original SAPPHON-607 signed receipt is not carried in a standalone 609 checkpoint, so 610 verifies it only as a documentary commitment within that signed 609 receipt; full original-byte provenance requires the earlier 607–609 evidence chain and its native qualification.

## Journal

The separate `witness610` SQLite table preserves the original signed request, original signed SAPPHON-609 checkpoint and exact signed response in one `BEGIN IMMEDIATE` transaction. A UNIQUE constraint permanently consumes each verifier challenge nonce in this local witness journal. Restart requires an externally retained witness highwater, rather than assuming the database's own final row is independently authoritative.

The `_audit` function streams history in bounded batches (1–4096 rows), rechecks every signed challenge and response, enforces exact ordinal and predecessor succession, then compares its final tip against the caller's retained tip.

The `verify_readback610` function independently validates a signed response under the enrolled witness, verifier, custody and acquisition public keys and caller-held historical tips. A signed response does not by itself establish where the checkpoint was stored or who administered the key.

## Adversarial test specification

`test_witness610.py` authors fourteen scenarios: signed readback, two successors across a new session, stale witness highwater, deleted original entry, substituted original checkpoint bytes, forged custody signature, forged verifier challenge, replayed challenge nonce, stale custody predecessor, wrong original acquisition highwater, duplicate signing-role enrollment, precommit exception rollback, POSIX child hard exit before commit and forged signed witness response.

Tests use real Ed25519 signatures and SQLite records with synthetic signed SAPPHON-609 checkpoint fixtures. **No local or GitHub Actions PASS is claimed until actual execution is observed.**

The workflow `.github/workflows/sapphon610.yml` compiles SAPPHON-609/610 source and executes these tests under Python 3.13 with cryptography. The workflow may require source dependency-layout reconciliation before execution succeeds.

## Release boundary

```
SIGNED CHECKPOINT READBACK
    != INDEPENDENT PHYSICAL CUSTODY

FINALITY => ORIGINAL RECOVERY
        AND SIGNED SUCCESSION
        AND INDEPENDENT CUSTODY
```

Still HOLD: independent remote operator and witness deployment, authenticated network transport, external retained highwater outside all mutable journals, live original 598→609 integration, independent checkpoint readback across processes, physical hard-crash durability, Rust parity and hosted GitHub Pages deployment.

## Next natural bound — SAPPHON-611

**Authenticated Remote Witness Transport & Independent Enrollment Evidence.** Implement an explicit network boundary and separately controlled witness authority, with enrollment attestations, immutable custody-tip retention, challenge consumption and independent restart audits. Refuse finality if signer/control identities or custody roots are not genuinely independent.
