# SAPPHON-674 — interrupted recovered-acknowledgment admission

Extends the SAPPHON-673 pinned, one-use signed-original admission journal to handle a lost response across the admission transaction boundary.

- Before SQLite COMMIT: a forced process exit (83) must leave no admission and recovery must reject the absent record.
- After COMMIT: a forced process exit (84) simulates loss of the acknowledgment response; reopening the journal must recover the *exact* retained signed-original bytes.
- Both repeated challenge consumption and a fresh challenge for the same acknowledgment highwater are rejected.
- Repeated readback must not create a second admission; altered signed originals must be rejected.
- The eight new checks are numbered 509–516, following 508 inherited controls.
- Interruption injection is gated by SAPPHON674_CI_EXIT=1 and is tested in a forked child on Linux.

**Boundary:** SQLite WAL and FULL synchronous mode are local durability mechanisms, not evidence of physical power-loss survival or independent custody. External custody, cross-database atomicity and independent finality remain **HOLD**.
