# SAPPHON-679 — interrupted one-use checkpoint recovery

Extends SAPPHON-678 with guarded process exits immediately before SQLite COMMIT (exit 83) and immediately after COMMIT (exit 84). On restart, a read-only logical recovery operation checks the challenge, retained signed-checkpoint digest, SHA-256 of the original signed source, and exact committed highwater tip. Eight tests numbered 549–556 exercise precommit rollback, postcommit persistence, same/new challenge replay denial, mismatch rejection, read-only repeated recovery, and tampering rejection.

The checkpoint digest represents the original source through the signed checkpoint. The original signed bytes remain in the upstream admission journal and are not newly copied into the 679 consumption table.

**Boundary:** this is a local SQLite/WAL and process-termination test, not a physical power interruption or independently managed external custody. **INDEPENDENT FINALITY: HOLD.**
