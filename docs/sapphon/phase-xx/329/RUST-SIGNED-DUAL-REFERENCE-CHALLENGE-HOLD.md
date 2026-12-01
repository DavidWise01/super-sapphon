# SAPPHON-329 — Signed Dual-Reference Challenge Consumption, Replay Highwater & Coordinated Re-Pinning HOLD

## Verified predecessor
SAPPHON-328 final `a22980ece816f906b136e2134a73394b396a0d48`; [Rust CI 46544799338](https://github.com/DavidWise01/super-sapphon/actions/runs/46544799338) SUCCESS and [Pages 46544798225](https://github.com/DavidWise01/super-sapphon/actions/runs/46544798225) SUCCESS.

## Implementation
- New dependency-free Rust binary `rust/sapphon-329` provides genuine Ed25519 issuer-signed challenges binding the exact bytes of a SAPPHON-328 checkpoint that itself binds the frozen SAPPHON-327 issuer lineage and the SAPPHON-324 retained minority history.
- `issue <issuer_pub> <dual_checkpoint328> <prior329_head64> <nonce64> stdout` emits a two-line canonical SHA-256-self-hashed signed-challenge message containing issuer public-key hash, exact dual checkpoint hash, expected prior SAPPHON-329 challenge highwater, nonce and permanent HOLD security fields. The issuer's private key signs those exact bytes with OpenSSL Ed25519.
- `consume <reg329> <prior329_head64> <b328> <dual_checkpoint328> <b327> <cp327> <b315> <issuer_registry> <issuer_anchor> <b324> <minor_registry> <minor_anchor> <nonce64> <issuer_pub> <issuer_pub_pin64> <dual_cp_pin64> <challenge_message> <ed25519_signature>` uses an advisory lock; checks hash-chained previous challenge receipts, expected highwater, unique challenge, caller-held issuer key fingerprint and dual-reference fingerprint, exact canonical challenge bytes, and genuine Ed25519 signature. It calls native SAPPHON-328 verify against the dual checkpoint's own session challenge and native SAPPHON-315 authorize against the issuer's current registry tip. Only then it appends a new SHA-256-linked, fsync'd receipt.
- `audit`, `capture`, and `readback` provide bounded caller-owned challenge ledger and detached highwater comparison. Capacity is 1,024 observations, with stop-at-capacity and no destructive rollover. An authentic signature cannot bypass a replayed nonce or stale prior head.

## Qualification
- End-to-end Python creates real distinct Ed25519 issuer keys, native SAPPHON-315 dual-signed rotations and source-owned SHA-256-valid synthetic SAPPHON-324 minority histories.
- Tests first and second signed challenges, persistent replay rejection across process restarts, stale highwater, forged signature, issuer key fingerprint substitution, dual checkpoint fingerprint substitution, retired issuer, stale historical highwater, tampered histories, and a newly self-consistent issuer/minority/reference world substituted by one controller.
- Original detached SAPPHON-329 highwater rejects a rewritten signed ledger; the attacker can still regenerate the entire local source-owned ecosystem and replace the retained pins unless they are protected by a real independent custody domain.

## Boundaries
- Issuer Ed25519 signatures are real; the issuer's identity and key custody are not independently authenticated. Synthetic historical minority rows test structural ancestry, not historical remote signature authority.
- SAPPHON-329 is an explicitly invoked new gate; earlier standalone tools remain callable. No atomic multi-process transaction across issuer/minority/challenge registries; only advisory Linux lock on the SAPPHON-329 challenge registry.
- Every success retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, and `decision=HOLD`. No externally anchored witness, quorum, winner or recovery is established.

`{{i}} .dlw`

Two histories retain their ancestors. Each new challenge binds both frozen references. Future recovery remains forbidden without independently authenticated custody.
