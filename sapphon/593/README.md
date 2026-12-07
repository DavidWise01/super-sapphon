# SAPPHON-593 — Signed One-Use Readback Transcript Highwater

**AUTHORITY HOLD.** Source and adversarial test code are committed; native tests have **not been executed in this turn**. No independent witness administrator, remote access, hardware power-cut qualification, or GitHub Pages deployment is established.

## Advance over SAPPHON-592

SAPPHON-592's readback journal could be erased without changing its separately signed checkpoint admission highwater. SAPPHON-593's `TranscriptWitness593` adds `witness_transcript593`, an ordinal sequence of signed, predecessor-linked transcript certificates. Each binds the original verifier challenge digest, challenge nonce, **exact response bytes' SHA-256**, witness checkpoint tip, original enrollment digest, and predecessor transcript tip.

The existing `witness_challenges592` row, signed readback response, and new transcript certificate commit in **one SQLite transaction**, guarded by `BEGIN IMMEDIATE`. On audit or restart, a one-to-one correspondence between all readback challenge records and all signed transcript records must hold, and the last transcript receipt digest must match an **externally retained** expected transcript tip. Deleting either row class, modifying a signed response, changing ancestry, replaying the nonce, or presenting a stale external tip must HOLD.

Callers must retain **both** the SAPPHON-592 witness admission tip and the SAPPHON-593 transcript tip outside the mutable database. Initial transcript tip is the 64-zero constant only for a genuinely empty transcript chain. After a committed readback, an old retained tip refuses reopening until an independently authenticated successor receipt is acknowledged. That is deliberate fail-closed behavior, not automatic repair.

## Qualification tests

`test_transcript593.py` specifies 10 dedicated cases: valid signed readback, removal of transcript, removal of consumed nonce, altered response, stale retained tip, nonce replay, exception rollback, two-challenge chain, predecessor substitution, and POSIX `os.fork()/os._exit(77)` before commit.

Run in a Python environment exposing all inherited SAPPHON dependency directories (492, 574, 584, 585, 588, 589, 590, 591, 592, 593) and `cryptography`:

`python sapphon/593/test_transcript593.py`

Tests must actually be run and green before claiming native qualification. The fork case does not prove sudden physical power loss or SSD flush behavior. SQLite `synchronous=FULL` is set, but that alone is not independent durability.

## Remaining limitations

1. Retained transcript tip is caller-supplied; its administrative independence is unverified.
2. This reference model records witness admission and transcript progress in one local administrative domain.
3. Crash between SQLite commit and external retention creates a pending acknowledgment; fail-closed restart does not prove safe automatic recovery.
4. No independent witness endpoint or mutually authenticated remote protocol has been built.
5. Signed history resists undetected edits only while enrolled verification keys and retained highwater remain independently trustworthy.
6. The parent SAPPHON-592 `readback` method remains available on the superclass. Integrators must require `TranscriptWitness593` for every challenge; do not mix both mechanisms against the same witness database.

**Next natural bound — SAPPHON-594:** independently retained witness-transcript successor acknowledgment, missing-ack reconciliation without issuing a second challenge, and remote-origin authentication.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
