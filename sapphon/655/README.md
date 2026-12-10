# SAPPHON-655 — signed reconciliation highwater succession

Records each observed SAPPHON-654 highwater as an Ed25519-signed observation
with a one-use challenge, exact predecessor, incrementing sequence and
bound admission commitment. The journal retains canonical original signed
bytes in SQLite WAL/FULL. Readback audits every historical signature.

Eight new cases cover two successors, restart readback, repeated challenges,
competing predecessor, changed reconciliation checkpoint, substituted witness
key, altered original bytes and attempted rollback to a formerly valid tip.

**Scope:** An enrolled key is simulated in GitHub CI. A local witness is not
an independently administered custodian. The 654 highwater and witness
signatures remain model fixtures. Physical power-loss and remote independent
readback remain unverified.

**Independent finality: HOLD.**
