# SAPPHON-302 — Caller-Retained Highwater & Coordinated Rewrite Detection

## Verified predecessor
SAPPHON-301 final commit `3833fbdd12f8a8ad886cff763c75a30ddcbc61ec`. [Native Rust CI 46431170398](https://github.com/DavidWise01/super-sapphon/actions/runs/46431170398) SUCCESS and [Pages 46431170693](https://github.com/DavidWise01/super-sapphon/actions/runs/46431170693) SUCCESS.

## Source-owned Rust implementation
- `rust/sapphon-302` is a read-only Rust highwater verifier. It makes no changes to original signed challenge archives, anchors, keys or recovery state.
- `capture <rust300> <rust299> <rust298> <archiveA> <anchorA> <archiveB> <anchorB> <archiveC> <anchorC> <challenge64> stdout` requires native SAPPHON-300 full three-way reconciliation through native 299/298 audit and readback. The output pins exact three SHA-256 heads, challenge, structural classification and canonical self-hash. It is explicitly labeled `custody=CALLER_RETAINED_UNVERIFIED`.
- `verify <pin> <rust300> <rust299> <rust298> <archiveA> <anchorA> <archiveB> <anchorB> <archiveC> <anchorC> <challenge64>` validates canonical pin format and self-hash, requires exact caller challenge, reruns native three-way reconciliation, and rejects changed structural classification or any changed head.
- On source-owned agreement with unchanged pin, the output is `EXACT_CALLER_PINNED_HIGHWATER` with zero independently authenticated witnesses, quorum authority NONE, admission DENY, recovery HOLD. Detection of a mismatch fails closed as `COORDINATED_REWRITE_DETECTED_BY_RETAINED_PIN_HOLD`.
- Synthetic regression starts with three identical valid native 298 archive histories and separately saved native highwater anchors. A single simulated attacker rewrites **all three** archived histories and **all three** per-archive detached anchors into a different but internally consistent SHA-256 chain. The unchanged reference pin is excluded from that attacker scope. Native 300 continues to observe complete source-owned agreement but SAPPHON-302 rejects the mismatch against the fixed pin.
- The regression separately demonstrates the trust limitation: if the attacker also replaces the pin, the local verifier accepts the forged, internally consistent history as source-owned exact match. A correct pin is consequently a *precondition*, not proof of custody.

## Security, custody, evidence limits
- `externally pinned` here means the **test harness retains a separate file outside the simulated rewrite set**. No external remote independent service, accountable third party, authenticated principal or hardware-backed monotonic pin is created or checked. This phase does not establish independent custody.
- The pin is a self-hashed local plaintext artifact, not an externally signed certificate. Full compromise of both archives and reference defeats local detection.
- The challenge nonce is user supplied and not a global trusted time or replay register.
- Rechecking is not one atomic snapshot across all three source-owned directories. Privileged rewrite/restore races can remain invisible.
- This regression uses synthetic structural SAPPHON-298 rows; it does not generate fresh independently signed Ed25519 custody proofs.
- There is no new witness admission, quorum, fork winner, quarantine release or recovery authorization.

**Independent witnesses 0 · quorum authority NONE · admission DENY · winner NONE · recovery_authorized false · decision HOLD.**

`{{i}} .dlw`

Past: retain a fixed outside-scope reference. Present: detect when the rewritten local histories disagree. Future: refuse authority without independently authenticated custody.
