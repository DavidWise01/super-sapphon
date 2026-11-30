# SAPPHON-306 — Signed Custody Receipt Exchange, Exact Challenge Matching & Coordinated Substitution HOLD

## Qualified predecessor
SAPPHON-305 final `efff28a68d6c702853328014f7ad62c749aff296`: [Rust CI 46442040353](https://github.com/DavidWise01/super-sapphon/actions/runs/46442040353) SUCCESS; [Pages 46442039958](https://github.com/DavidWise01/super-sapphon/actions/runs/46442039958) SUCCESS.

## Native Rust implementation
- `rust/sapphon-306` is a separate read-only receipt creator and verifier. `receipt <checkpoint> <pub> <controller> <challenge64> stdout` emits a canonical two-line self-hashed source-owned receipt for the exact SAPPHON-305 checkpoint bytes, public key PEM bytes, claimed controller and shared challenge.
- Signer signs the entire two-line receipt externally using Ed25519. SAPPHON-306 never receives or stores private signing keys.
- `compare <rust305> <rust304> <registry> <tip_anchor> <cpA> <receiptA> <sigA> <pubA> <cpB> <receiptB> <sigB> <pubB> <challenge64>` validates canonical receipt digests, exact checkpoint and key fingerprints, shared challenge and detached Ed25519 signatures. It then invokes native SAPPHON-305 issuance-lineage verification for **each** checkpoint against a supplied SAPPHON-304 registry and its current detached tip.
- Explicit classifications are `MATCHED_CROSS_CONTROLLER_CLAIMS_UNVERIFIED_HOLD`, `SAME_CONTROLLER_LABEL_NO_INDEPENDENCE_HOLD`, `SHARED_SIGNING_KEY_NO_INDEPENDENCE_HOLD`, and `DISTINCT_VALID_CHECKPOINT_LINEAGES_HOLD`. Both receipts and checkpoint identities remain visible and neither is elevated to quorum evidence.
- Integration uses real OpenSSL Ed25519 signatures and native SAPPHON-304 issuance and SAPPHON-305 checkpoint operations. Tests matching distinct claimed signers, repeated source-owned readback, one shared signing key, identical controller labels, challenge mismatch, forged signature, public-key substitution, different valid issuance prefixes, rollback beneath the pinned prefix and coordinated replacement of the issuance register with new locally signed receipts.

## Strict boundary
- The independent controllers and keys in CI are synthetic. Two distinct signing keys and labels do **not** verify that two independent organizations or hardware roots hold them.
- Historical receipt signatures attest byte identity for claimed keys. They cannot establish that a controller did not forge both identities or rewrite a registry, pin and all signed receipts.
- The code deliberately rejects rollback relative to a retained anchor but can accept a fully replaced, internally consistent issuance history when the caller also supplies its attacker-replaced checkpoint and anchor. Such a result stays `independent_witnesses=0`.
- There is no remote custody service, mutually authenticated issuance source, protected monotonic challenge register, trusted timestamp, distributed quorum, admission, winner or recovery authorization.
- Native qualification checks occur as separate process invocations and do not provide atomic cross-host snapshots.

**independent_witnesses 0 · quorum_authority NONE · admission DENY · winner NONE · recovery_authorized false · decision HOLD.**

`{{i}} .dlw`

Past retains signed checkpoint ancestry. Present compares claims without promoting ownership. Future requires actual independent custody.
