# SAPPHON-304 — Persistent Issuance Highwater, Signed Response Consumption & Replay HOLD

## Qualified predecessor
SAPPHON-303 final `48cebf8b43eeb20138c6a3d0143592f7238be013` passed native [Rust CI 46434375345](https://github.com/DavidWise01/super-sapphon/actions/runs/46434375345) and [Pages 46434373508](https://github.com/DavidWise01/super-sapphon/actions/runs/46434373508).

## New native Rust
- `rust/sapphon-304` maintains a separate source-owned, hash-linked append-only issue/consume ledger, with a bounded 1,024-row capacity, sequential numbering, full ancestry validation, advisory Linux flock and synchronous writes.
- `issue <registry> <pin> <controller> <nonce64>`: hashes the supplied caller-retained SAPPHON-302 pin and adds a unique ISSUE row. A duplicate nonce is rejected. The issuer is **not an independently authenticated remote source**.
- `consume <registry> <rust303> <challenge> <sig> <pin> <enroll> <pub> <rust302> <rust300> <rust299> <rust298> <A> <anchorA> <B> <anchorB> <C> <anchorC> <pinNonce> <custodyNonce>`: demands a preceding matching ISSUE, an unconsumed custody nonce, the same pinned reference and controller identity, an exact current SAPPHON-303 Ed25519 signature and full SAPPHON-302/300/299/298 highwater revalidation. The consumption is appended once.
- `audit <registry> [expectedHead]`: validates complete chronological ISSUE/CONSUME ancestry and optional independent retained expected head. `capture <registry> stdout` emits a self-hashed source-owned detached highwater. `readback <registry> <anchor>` demands byte-exact detached head.
- Native integration tests real Ed25519 signing, repeated issuance rejection, restart-safe consume-once behavior, unissued responses, matched key/nonce/pin, retained-anchor rollback, and shared-controller full rewrite.

## Adversarial limit
- A controller that controls **both** issuance and signing can rewrite the issuance registry, all archive histories, detached anchors and pin, then produce a new self-consistent signed response. The test demonstrates this succeeds as source-owned consistency, **not** independent custody.
- An unchanged separately retained expected head detects the rewrite, but there is no independently authenticated remote custodian or protected monotonic write-once reference in this phase.
- Advisory flock gates cooperating writers; it does not stop privileged rewriting or recover safely from interrupted writes or a compromised OS.
- Source-owned timestamps and nonces cannot substitute for independently issued challenges. The issuer identity and signing key remain simulated.
- Cross-process checks and upstream verification are not one atomic distributed snapshot; privileged TOCTOU edits are outside the verified boundary.

**Independent witnesses 0 · quorum authority NONE · admission DENY · winner NONE · recovery false · decision HOLD.**

`{{i}} .dlw`

Past issues a nonce. Present consumes a valid signed response once. Future refuses independent authority without separate custody.
