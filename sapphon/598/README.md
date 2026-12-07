# SAPPHON-598 — External Adoption-Highwater Acceptance and One-Use Readback Consumption

**AUTHORITY HOLD. Source and tests committed; native execution and independent custody not established.**

SAPPHON-597 authenticates an original committed SAPPHON-596 adoption certificate after its response is lost. The recovered readback is documentary until an independently enrolled keeper signs and persistently retains it. SAPPHON-598 supplies a **reference local keeper** to demonstrate that boundary without representing separate SQLite files as separately controlled authorities.

## Implementation

`accept598.py` provides `ExternalAcceptance598` with an independently named keeper signing key and an append-only SQLite `accepted598` journal. A one-use signed SAPPHON-597 query and the acceptance receipt are **consumed/inserted in the same SQLite transaction** (`BEGIN IMMEDIATE`, `PRAGMA synchronous=FULL`). The signed acceptance record commits to:
- exact canonical bytes of the original signed SAPPHON-596 adoption certificate;
- the signed SAPPHON-597 readback envelope, readback challenge nonce and SHA-256;
- predecessor adoption tip, accepted successor adoption tip, predecessor keeper acceptance tip;
- enrolled adopter and verifier public keys and enrollment digest.

On restart the historical chain is revalidated from genesis. Every row's ordinal, predecessor links, original signature, readback envelope signature, hashes and keeper signature must match. The supplied expected keeper tip is compared against the final journal tip. Deletion or historical modification is rejected **provided the expected highwater is actually retained outside mutable keeper storage**.

`verify_acceptance` checks a keeper-signed receipt against the original query and SAPPHON-597 result without querying the keeper journal. It does not write the acceptance highwater to an independent service.

## Test specification

`test_accept598.py` contains **12 selected cases**: valid acceptance, restart, stale keeper highwater, duplicate challenge, second-query same adopted successor, forged verifier, altered adoption certificate, deleted acceptance history, tampered keeper receipt, exception rollback, POSIX child hard-exit before commit, and forged keeper signature.

Run from a native Python environment with `cryptography` and inherited module folders for SAPPHON-492/574/584/585/588/589/590/591/592/593/594/595/596/597/598 on `PYTHONPATH`:

`python sapphon/598/test_accept598.py`

**Qualification: 12 authored, execution unverified.** A test file's presence, an HTML status page, and a successful GitHub commit are not passing tests. The POSIX hard-exit scenario is not a physical power-loss test.

## Explicit remaining HOLD conditions

1. The keeper uses a separate SQLite file in the reference suite; no separately operated remote custodian, key lifecycle or offsite immutable retention has been qualified.
2. A lost acceptance acknowledgment after keeper commit leaves a pending one-use acceptance. SAPPHON-598 refuses duplicate queries; exact original committed keeper-receipt readback is not yet implemented.
3. A rollback of both the keeper database and its caller-supplied expected tip can defeat local detection.
4. The signed readback envelope and accepted original are stored with the acceptance record, but a full original SAPPHON-597 and SAPPHON-596 verifier is required at admission and must be replayed independently for strong provenance.
5. No cross-domain atomicity, hardware durability, remote authenticated transport or GitHub Pages live deployment is claimed.

## Next natural bound — SAPPHON-599

**Committed Keeper Acceptance-Receipt Readback After Acknowledgment Loss.** Reacquire the exact signed SAPPHON-598 acceptance certificate using the externally retained predecessor acceptance tip and original SAPPHON-597 challenge; no replacement certificate and no second consumed readback nonce. Preserve HOLD until a separate keeper authority authenticates durable historical possession.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
