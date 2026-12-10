# SAPPHON-664 — authenticated recovery acknowledgment highwater

Verify a bounded set of recovered SAPPHON-663 acknowledgment journals
against a **separately supplied** sequence, highwater, immediate predecessor,
acknowledgment challenge, admission identity and commitment, selected 661
acknowledgment checkpoint, and byte-identical original signed witness receipt.

Each candidate's complete historical chain is reverified against the exact
SAPPHON-662 admission before selection. Only one matching candidate is
permitted; old snapshots, competing otherwise valid history, altered
predecessors, substituted signed bytes and duplicate paths fail closed.

Eight new adversarial controls (#429–436) check restart, empty restored
journal, valid alternative history, rollback after second succession,
wrong predecessor, substituted original bytes, forged admission commitment,
and duplicate candidate paths.

**Scope:** Caller-supplied pins are synthetic test fixtures. This code
does not verify that the pins are independently signed or held by a
separate custodian. No physical crash or external custody qualification
is claimed. **Independent finality: HOLD.**
