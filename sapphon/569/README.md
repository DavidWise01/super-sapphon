# SAPPHON-569 — Authenticated Original Remote Receipt Recovery

**Local reference qualification:** 16/16 new exact-recovery tests PASS; 15/15 inherited live mTLS regression tests PASS. Selected suites used Python ResourceWarning-as-error.

SAPPHON-569 adds a persistent remote receipt store and a signed, nonce-bound recovery readback. The remote custodian retains the **original canonical signed floor response** under the consumed nonce and request digest. A restarted client with an existing durable RESERVED record can recover those retained bytes over pinned mTLS, authenticate their ancestry, then commit that original response without re-consuming the nonce.

The test suite exercises a real child-process os._exit(68) after remote response but before local commit, followed by custodian restart and exact receipt recovery. Other cases reject altered/missing receipts, wrong TLS credentials, stale inventory, forged signer and invented original receipt.

**AUTHORITY HOLD:** The custodian is locally administered. Remote nonce consumption and storing its original receipt use two different SQLite databases; failure between those operations remains unrecoverable and must HOLD. Joint replacement of databases and every external verifier pin is not defeated. Recovery challenge nonces are authenticated but are not independently consumed in an append-only remote journal.

The complete reproducible implementation, adversarial tests, inherited dependencies, SHA-256 manifest and execution logs are in the SAPPHON-569 reference archive delivered in the conversation.

Next natural bound: **SAPPHON-570 — Atomic Remote Receipt Admission & Consumed-Nonce Inventory Floor.**
