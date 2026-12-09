# SAPPHON-646 — independent-custodian enrollment boundary

SAPPHON-646 **does not enroll an independent operator**. It verifies signed
evidence against a custodian public key, operator identity, and previously
retained highwater supplied by a caller. An operator must arrange custody
outside the GitHub repository, Actions artifacts, Actions secrets, and
administrative control of the source project.

For real independent evidence the custodian must separately:

1. Establish and retain its own Ed25519 private signing key. Publish its
   authenticated public key and administrator identity via an out-of-band
   enrollment channel.
2. Independently fetch and verify the immutable SAPPHON-644 public bytes and
   SAPPHON-645 signed checkpoint. A caller-provided receipt alone is not proof.
3. Persist the exact signed SAPPHON-646 evidence, including sequence,
   source commitment, previous external digest and checkpoint digest, with a
   storage durability and rollback protection mechanism not controlled by
   the source publisher.
4. Deliver the signed evidence and its trusted current highwater from that
   independently controlled store on **each** admission.
5. Demonstrate rollback of all GitHub-side evidence while the external
   custodian retains its current checkpoint; ensure stale history is refused.

Unit tests use simulated signing keys and evaluate signature, source binding,
operator substitution and trusted-highwater matching. They cannot prove the
independence of an operating entity or the crash safety of its storage.

**Qualification outcome must remain INDEPENDENT FINALITY: HOLD** until
separately authenticated external enrollment, remote custody readback and a
live independent rollback test are actually performed.
