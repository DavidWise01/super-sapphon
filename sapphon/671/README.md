# SAPPHON-671 — recovered receipt acknowledgment succession

Maintain a separate append-only SQLite WAL/FULL acknowledgment ledger for
original SAPPHON-670 recovered receipt admissions. Each entry binds a
fresh one-use acknowledgment challenge, the earlier recovery-admission
challenge and commitment, the exact original signed witness receipt,
the source receipt highwater, sequence and predecessor acknowledgment tip.
Full historical verification replays the original SAPPHON-670 admission.

Controls #485–492: original signed readback, two successive distinct
recovery acknowledgments, challenge replay after restart, alternate challenge
duplicate original refusal, exact recovered byte identity, stale retained
highwater refusal, conflicting predecessor and altered local signed bytes.

**Independent finality: HOLD.** Trusted pins, signatures and keys in CI
are synthetic local fixtures. Actual independent signed checkpoint custody,
physical power-loss survival and cross-database atomicity remain unverified.
