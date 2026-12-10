# SAPPHON-683 — interrupted signed-anchor acknowledgment recovery

Extends SAPPHON-682 with deliberately terminated processes immediately before (83) and after (84) SQLite COMMIT. On reopening, a readback verifies the exact signed acknowledgment signature, challenge, anchor SHA-256, highwater and current journal tip without a new admission. Tests #581–588 cover precommit absence, postcommit persistence, challenge replay, alternate-nonce same-anchor rejection, changed signed bytes, read-only repeated recovery and tampering rejection.

The tests simulate process termination, not hardware power loss. The anchor signer and trusted key are local test fixtures. **INDEPENDENT EXTERNAL CUSTODY / FINALITY: HOLD.**
