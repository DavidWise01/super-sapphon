# SAPPHON-660 — exact acknowledgment checkpoint selection

Compare all separately presented SAPPHON-659 acknowledgment journals
against caller-supplied retained sequence, highwater, predecessor, challenge,
658 admission commitment and original signed 655 witness receipt bytes.

Each candidate's entire acknowledgment history is audited against the
underlying committed SAPPHON-658 admission. A single matching candidate is
required; signed alternative branches, old restored journals, changed
predecessors, changed original bytes and duplicate candidates fail closed.

Eight test cases (#397–404) cover restart, empty restoration, competing
valid history, later-tip rollback, substituted predecessor, signed-byte
mismatch, changed admission commitment and duplicate journal paths.

The acknowledgment chain is digest-linked, not signed by an independently
operated custodian. GitHub CI retains only synthetic pins and local keys.
Neither remote independent custody nor physical power-loss resilience has
been verified. **Independent finality: HOLD.**
