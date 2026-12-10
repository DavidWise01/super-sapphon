# SAPPHON-653 — interrupted admission commit reconciliation

The model extends SAPPHON-652 with two real subprocess termination windows:
exit code 83 before SQLite COMMIT and exit code 84 after COMMIT but before
the caller receives acknowledgment. A newly opened journal verifies exact
retained admission bytes against a caller-supplied admission digest and
source highwater. Reconciliation is read-only with respect to consumed
admissions; it neither retries the commit nor constructs substitute history.

Eight adversarial controls cover precommit rollback, postcommit readback,
lost-ack replay, changed token on the same receipt, forged admission tip,
stale source highwater, journal byte tampering, and repeated recovery
without repeated consumption.

**Trust boundary:** The trusted pins are synthetic in CI. These are process
termination and SQLite transaction tests, not physical power-loss tests.
An actual separate custody domain and GitHub Pages deployment are unverified.

**Independent finality: HOLD.**
