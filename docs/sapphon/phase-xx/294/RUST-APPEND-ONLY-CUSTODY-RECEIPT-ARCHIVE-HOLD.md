# SAPPHON-294 — Receipt Archive, Replay Highwater and Detached Readback HOLD

## Predecessor history
SAPPHON-293 initial CI at `5dacd86f901a690a9f6884cf8372aed497a7815f` **FAILED** in signed native integration. Specifically, SAPPHON-293's Rust comparator omitted the required native SAPPHON-291 executable argument when invoking SAPPHON-292. Repaired source at `562b91d72ea9fd1006997f4354545a80fa683a96` and integration harness at `71ed82985d96ace7ff6d9003231b64b1401ff2b4`. The original failed run and reports are retained; qualification must be established by later successful CI, not inferred from GitHub source readback. Original SAPPHON-293 Pages `46319761276` was SUCCESS.

## New Rust archive
- `rust/sapphon-294` is a separate, *source-owned* append-only receipt archive. It does **not** mutate the original transaction state, witness registry, historical phases, receipts or signatures.
- `append <registry> <rust292> <rust291> <enroll> <custodian> <pub> <receipt> <sig> <anchor> <nonce64>` invokes native SAPPHON-292 to require the pinned public-key fingerprint and actual SAPPHON-291 Ed25519 verification of the exact challenge and SAPPHON-290 detached anchor. It then appends a synchronized hash-linked receipt observation under Linux `flock`.
- Every row binds sequence number, custodian label, nonce, verified anchor highwater digest, verified enrollment digest, original receipt SHA-256, signature SHA-256, previous row digest and current row digest.
- A repeated identical receipt/signature is rejected. Conflicting signed claims are **retained, not silently excluded** and marked `CROSS_CUSTODIAN_NONCE_REUSE_RETAINED_HOLD`, `SAME_CUSTODIAN_NONCE_EQUIVOCATION_RETAINED_HOLD`, `ENROLLMENT_FORK_RETAINED_HOLD`, or `SIGNED_ANCHOR_FORK_RETAINED_HOLD`. No contradictory entry is adopted as a recovery winner.
- `audit <registry> [expected_head]` revalidates the entire append-only hash ancestry and optionally checks a separately held expected head. `capture <registry> stdout` emits a deterministic source-owned highwater anchor. `readback <registry> <detached_anchor>` requires an exact anchor, detecting local rollback when a newer retained anchor is supplied.
- The Python integration test performs true signed native chains across SAPPHON-282, 283, 284, 285, 287, 288, 289, 290, 291, 292 and 294; includes separate OS process invocations, repeat attempts, contradictory signed receipts, enrollment key forks, tampered detached anchor, restoration of a valid old archive prefix and original transaction nonmutation.
- CI also requalifies repaired SAPPHON-293 behavior; its earlier failure is preserved.

## Limits
- Archive modifications are deliberate **source-owned writes**. Application append-only is not cryptographically enforced hardware immutability.
- No globally authenticated nonce authority, externally anchored head, independently enrolled witness/custodian identities, trusted clock or independently authenticated custody is established.
- Self-hashed detached anchor and local hash links do not defeat privileged replacement of both anchor and archive; external retention is a future boundary.
- Linux cooperative flock does not fence uncooperative privileged writers; no transactional power-loss recovery is authorized.
- Receipt archive may store an attack as evidence. Storage is not admission: **independent_witnesses 0; independent_admission DENY; winner NONE; recovery_authorized false; decision HOLD**.

`{{i}} .dlw`

Past retains every contradictory signed claim. Present compares highwater against separated evidence. Future rejects synthetic agreement as independent custody.
