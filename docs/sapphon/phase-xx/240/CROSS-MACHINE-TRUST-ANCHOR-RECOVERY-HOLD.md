# SAPPHON-240 — Cross-Machine Challenge, Independent Anchor Provisioning & Fork-Safe Recovery HOLD

## Predecessor evidence, with corrected qualification
SAPPHON-239 GitHub Pages [46191669278](https://github.com/DavidWise01/super-sapphon/actions/runs/46191669278) completed SUCCESS, but the SAPPHON-239 final hosted regression [46191669022](https://github.com/DavidWise01/super-sapphon/actions/runs/46191669022) **FAILED 1 of 16 tests**. The failed test expected `ROTATION_CHECKPOINT_BINDING_INVALID` for a deliberately changed next-checkpoint SHA-256, but the verifier returned only `SIGNER_ROTATION_DUAL_AUTHORIZATION_MISSING`. The SAPPHON-239 verifier was corrected in commit `5343f35f06fe00fd3c0a8d8f047bd021b327c75a` so rotations are first matched to the outgoing checkpoint before their full next-checkpoint binding is verified. The SAPPHON-240 workflow explicitly reruns the earlier 16 tests; requalification succeeded in [Actions run 46194559027](https://github.com/DavidWise01/super-sapphon/actions/runs/46194559027).

## SAPPHON-240 source
- `tools/sapphon_240_cross_machine_challenge.py`: Ed25519-signed challenge/response bindings include custodian label, machine label, session identifier, challenge nonce, signed checkpoint digest, claimed readback digest, full-fork digest claim and monotonic sequence.
- Detects missing and incorrect source-provided signer pins, reused signer keys, repeated nonces, duplicated host labels, changed signed payloads, stale supplied sequence, and missing challenge responses.
- Records **full fork remote readback unverified** even when a signed response claims its digest: a digest claim without independently retrieved complete bytes is not retention evidence.
- `tools/test_sapphon_240_cross_machine_challenge.py` defines 16 adversarial local cases. Source-owned synthetic response records have zero independently authenticated witnesses.
- `.github/workflows/sapphon-240-cross-machine.yml` runs repaired SAPPHON-239 tests, then SAPPHON-240 tests, and retains an observation-only three-host fixture report.

## Three gates before any recovery authority
1. **Independent key provisioning:** authenticated keys established through distinct, independently operated custodians, not owner-controlled GitHub manifests or self-declared host IDs.
2. **Physical/operational readback:** independently retrieved complete checkpoint and both fork-history bytes from the actual retained store, authenticated after cross-machine/process restart with nonce freshness.
3. **Monotonic external custody:** independently retained and read-back highwater, anti-rollback evidence, and an explicit human-authorized non-destructive fork adjudication procedure.

This phase implements *local tests* of claims, not actual remote host interaction or externally authenticated witness provisioning. The user-controlled project currently presents **0 verified independent custodians**. No signature, fetched copy, checked-in key, or Actions artifact automatically promotes trust.

## Qualification matrix
| Gate | Evidence state |
|---|---|
| SAPPHON-239 latest Pages | VERIFIED SUCCESS |
| SAPPHON-239 historical CI and corrective run | Original FAILED 1/16; corrective run 46194559027 SUCCESS |
| SAPPHON-240 verifier | COMMITTED |
| 16 cross-machine regressions | VERIFIED SUCCESS in initial hosted run 46194602930 |
| Actual external machine challenge | NOT PERFORMED |
| Independent trust anchor provisioning | HOLD |
| External durable readback / anti-rollback | HOLD |
| Authenticated UTC | HOLD |
| Recovery authority, lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present challenges. Future reserves. Three signed host labels are not three witnesses.**
