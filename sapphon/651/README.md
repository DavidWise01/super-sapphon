# SAPPHON-651 — competing signed recovery branch qualification

Qualification audits each separately presented SQLite journal against the
same enrolled public key, source checkpoint and complete signed history.
Only one candidate matching the caller-supplied current (sequence, digest)
and exact final receipt predecessor is accepted. Duplicate candidates, stale
forks, missing journals, altered records and missing trusted highwater fail
closed.

**Important:** The retained highwater in CI is a synthetic test fixture,
not obtained from an independent operator. A caller choosing its own
trusted pin could authorize an attacker-controlled branch. A genuine
independently retained pin must be authenticated outside the candidate
journals and outside the GitHub administration domain.

**Independent finality: HOLD.**
