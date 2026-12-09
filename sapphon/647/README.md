# SAPPHON-647 — external custodian operating boundary

SAPPHON-647 introduces an HTTPS client for third-party custodian evidence.
There is **no enrolled independent operator at publication time**. Tests use
a synthetic response supplied through a fake transport, not an external site.

To attempt a live verification, an independently administered custodian must:

1. Keep its Ed25519 signing key and current signed highwater outside all
   GitHub-controlled storage, repositories, workflows, tokens and credentials.
2. Independently verify the exact SAPPHON-644 source and signed 645 checkpoint.
3. Serve its exact 646 signed record as canonical JSON from a stable
   HTTPS URL on its own domain, at `/sapphon/647/evidence.json`.
4. Deliver public key, identity, operator domain, trusted 645 checkpoint
   digest and external highwater over an authenticated out-of-band enrollment
   channel. Do not trust values supplied by the same HTTP response.
5. Verify that the independent operator has effective administrative control
   outside the publisher's control; SAPPHON-647 code cannot establish this.
6. Test resurrection of a stale GitHub source alongside a newer retained
   external highwater and confirm admission refuses the rollback.

The programmatic entrypoint is
`from live_custodian647 import live_from_environment`.
It requires the six `SAPPHON647_*` enrollment variables documented
in the implementation. Missing enrollment **raises Hold**.

The hosted qualification checks 300 DISTINCT tests and reports
**INDEPENDENT FINALITY: HOLD**, not an externally verified witness.
