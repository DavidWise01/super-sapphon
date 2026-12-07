# SAPPHON-592 — Signed Witness Admission & Persistent Readback

**AUTHORITY HOLD. Not independent finality.**

The `Witness592` reference service persists SAPPHON-591 checkpoint certificates and signed witness admission receipts in a second SQLite database. The independent verifier MUST retain the original enrollment checkpoint digest and the latest witness receipt digest outside this database. Each appended checkpoint is checked against full signed predecessor history with the SAPPHON-591 chain verifier.

`readback(challenge)` authenticates a verifier-signed challenge, checks the claimed witness highwater, enforces one-use nonce consumption and signs a response binding the challenge hash, checkpoint digest, ordinal and witness tip. Nonce consumption and response are inserted in one SQLite transaction. `verify_readback` compares the signed response with external historical pins.

## Local testing

The implementation and 11 scenario tests were initially exercised in a local Python fixture with lightweight stand-ins for `succession492` and `highwater591`; **11/11 local fixture checks passed**. These checks do not establish compatibility with the complete repository lineage, and cannot be interpreted as hosted integration results or hardware crash resilience. The committed tests are designed to run against the actual imports, from a Python environment exposing all inherited module directories and `cryptography`.

Scenarios: genesis and restart; signed readback; nonce replay; foreign verifier; stale missing pin; substituted genesis; substituted readback checkpoint; controlled admission interruption; controlled readback interruption; corrupted witness record; deliberately documented challenge-log truncation gap.

## Security boundaries

- The witness is only a separate SQLite file in the reference design, **not** a remote independently administered witness endpoint. No socket, service identity, access policy, independent enrollment authority, hardware-backed signing key, or durable offsite storage has been implemented.
- The authority that can replace the witness file and all external verifier pins can still counterfeit a new history. Signed certificates do not replace the need for genuinely independent retained historical highwater.
- The witness receipt tip commits to checkpoint admissions, **not the readback-challenge transcript**. Erasing `witness_challenges592` rows is undetected if the witness checkpoint table is otherwise intact. This is exposed by test 11; its passing result is a *known-gap demonstration*, not a tamper-rejection success.
- Controlled exceptions are not abrupt process termination. Cross-database atomicity, power-loss durability, live remote challenge consumption, and third-party custody have not been qualified.
- The enrolled genesis checkpoint digest MUST be obtained and retained from a trusted source before witness initialization.

**Next natural bound — SAPPHON-593:** bind a durable signed readback-transcript highwater to witness admission ancestry, then run true process-exit crash/restart tests and remote-source readback; independently administered external custody remains HOLD.

FINALITY => ORIGINAL RECOVERY AND SIGNED SUCCESSION AND INDEPENDENT CUSTODY.
