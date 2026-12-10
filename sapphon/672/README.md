# SAPPHON-672 — pinned recovered-receipt acknowledgment verification

Read candidate SAPPHON-671 journals with a separately presented trusted
sequence, acknowledgment highwater, predecessor digest, one-use challenge,
original SAPPHON-670 recovery challenge and commitment, recovered-receipt
highwater, and byte-exact signed original witness bytes.

Every candidate is fully audited against the SAPPHON-670 admission.
Only one match is admissible. Tests #493–500 cover exact restart recovery,
an empty restored history, a competing validly digested history, stale
first highwater after second successor, wrong predecessor, original-byte
substitution, forged recovery commitment and duplicate candidate path.

**INDEPENDENT FINALITY: HOLD.** The presented highwater pin and signing
keys are synthetic CI fixtures, not independent externally signed
custody evidence. Physical power loss and distributed atomicity have
not been tested.
