# SAPPHON-568 — Live mTLS Floor Consumption and Client Crash Recovery

## Selected qualification

**29/29 PASS:** 14 new SAPPHON-568 cases plus 15 inherited live SAPPHON-566 cases, executed using `python -W error::ResourceWarning -m unittest -v test_live568.Live568Tests`. Original run: `selected568.log`.

## Mechanism

- Reserve the exact nonce and signed request digest in the local SQLite consumption journal **before** any network read.
- Validate the server's TLS peer certificate fingerprint on the **same connection** used to consume the original challenge.
- Verify the remote operator's historical receipt, signed floor certificate, enrollment pin, floor tip, inventory digest, and request digest.
- Commit the exact canonical signed outer response and its SHA-256 digest only if the original reservation remains `RESERVED`.
- A real child-process `os._exit(68)` after remote consumption and before local commit leaves `RESERVED` permanently on HOLD; the remote ledger also rejects challenge reuse.
- Restart, forged response, server outage, ledger truncation, wrong TLS identity, and stale historical inventory tests are included.

## Boundaries / limits

**AUTHORITY HOLD.** Remote and local writes are not atomic. The crash test uses an OS child process and loopback mTLS service, not two independently administered servers. The server's consumed receipt is not independently escrowed to authorize completion after client death. Thus the client intentionally refuses recovery of a missing response; this is fail-closed, not successful completed receipt recovery. A simultaneous deletion of the journal and verifier pin can still conceal the original history. Physical power-loss and independently administered custody remain unverified. The inherited 15 tests are not a full project-wide regression.

## Execution

```sh
python -W error::ResourceWarning -m unittest -v test_live568.Live568Tests
sha256sum -c SHA256SUMS
```

**Hegemonic. Diodic. Temporal.**
