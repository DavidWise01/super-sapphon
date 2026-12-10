# SAPPHON-668 — pinned recovery-receipt highwater and competing history refusal

Verify SAPPHON-667 candidate journal histories against an externally
**presented** current sequence, receipt highwater, predecessor, receipt
challenge, SAPPHON-666 admission nonce/commitment, recovery-acknowledgment
highwater, and byte-for-byte original signed witness receipt.

Every candidate's full chain is audited against original SAPPHON-666
committed selections. One unique matching candidate is required. Eight
adversarial controls #461–468 cover restart, restored empty journal,
competing otherwise valid history, stale sequence after second successor,
wrong predecessor, original signed bytes substitution, retained
admission commitment substitution, and duplicate paths.

**INDEPENDENT FINALITY: HOLD.** This is local fixture-qualified selection,
not an independent digital signature from an outside custodian.
No physical power-loss testing or independent external highwater retention
has been established.
