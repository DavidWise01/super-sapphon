# SAPPHON-307 — Persistent Signed Receipt History, Replay Rejection & Detached Highwater HOLD

## Qualified predecessor
SAPPHON-306 final commit `058bc4622c78122babcc306a7453d313da48e37b`; [Rust CI 46445685313](https://github.com/DavidWise01/super-sapphon/actions/runs/46445685313) SUCCESS and [Pages 46445683984](https://github.com/DavidWise01/super-sapphon/actions/runs/46445683984) SUCCESS.

## Native implementation
- `rust/sapphon-307` adds a separate, bounded, source-owned, SHA-256-linked persistent ledger of verified SAPPHON-306 signed receipt *pairs*. It uses an advisory Linux flock, sequential row hashes, sync and a 1,024-row upper bound.
- `append <archive> <rust306> <rust305> <rust304> <registry> <tip> <cpA> <receiptA> <sigA> <pubA> <cpB> <receiptB> <sigB> <pubB> <challenge64>` invokes native SAPPHON-306 pair verification, which validates both real Ed25519 signatures and exact SAPPHON-305 checkpoint ancestry, before retaining hashes of each signature, public key, receipt, checkpoint and pair comparison output.
- Exact pair replays are rejected. A distinct verified pair using the same challenge is retained with `CONTRADICTORY_CHALLENGE_PAIR_RETAINED_HOLD`. This is evidence of contradiction, not a new independent witness.
- `audit <archive> [expected_highwater]` checks complete sequential SHA-256 ancestry and optionally a retained head. `capture <archive> stdout` exports a two-line self-hashed detached highwater. `readback <archive> <anchor>` compares canonical current head with the retained reference.
- Regression creates a real SAPPHON-304 issuance, SAPPHON-305 checkpoint, two Ed25519 keys and detached signed SAPPHON-306 receipts. Tests replay after restart, contradictory verified signed response under same challenge, signature forgery, key substitution, missing upstream highwater, full hash-chain audit, valid prefix rollback and coordinated replacement of keys, issuance and custody archive.

## Limitation and custody boundary
- Keys, controller labels, registries, local detached highwater references and archives are synthetic and source-owned in CI. A valid Ed25519 signature establishes key possession, not independent controller identity.
- Advisory `flock` controls cooperating processes only; OS-level adversaries can replace the log and all anchor files. Synchronous append is not hardware-backed immutability or crash-atomic transaction commit.
- The append operation runs native verification and then hashes input bytes; upstream files are not locked across processes. This does not defend against hostile concurrent mutation of the upstream evidence during revalidation.
- Source-owned hash-chain agreement is not an authenticated external timestamp, independent checkpoint, independently issued challenge or authority to release a quarantine.
- No independently authenticated custody, quorum, winner, admission or recovery authorization is granted.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past preserves signed custody. Present rejects exact replay and retains verified contradictions. Future refuses unearned independent authority.
