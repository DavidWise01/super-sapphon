# SAPPHON-325 — Issuer-Signed Minority Challenge, Expected Highwater & Source-Owned Trust Pin HOLD

## Qualified predecessor
SAPPHON-324 final `018459fd30e5d2e47c6a2efbfcae568b2a0892f8`. [Rust CI 46539486428](https://github.com/DavidWise01/super-sapphon/actions/runs/46539486428) SUCCESS, [Pages 46539484971](https://github.com/DavidWise01/super-sapphon/actions/runs/46539484971) SUCCESS.

## Native Rust interface
- New `rust/sapphon-325` provides *actual* Ed25519-signed issuer challenges bound to the pre-existing SAPPHON-324 persistent minority challenge registry.
- `issue <issuer_pub.pem> <frozen_minority_323> <expected_324_head> <nonce64> stdout` creates a strict canonical two-line SHA-256 self-hashed challenge. It binds exact public-key PEM digest, frozen-minority bytes digest, expected prior highwater, nonce and permanent HOLD fields. The issuer signs the exact challenge file externally using OpenSSL Ed25519.
- `accept <native324> <registry324> <expected_head> <issuer_pub> <pinned_issuer_key_sha256> <freeze323> <pinned_freeze_sha256> <nonce64> <challenge_file> <signature_file> <native323> <original_cpC> <original_refC> <native322> <native320> <native319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` checks caller-supplied expected 324 highwater, fixed pinned issuer public-key digest, fixed pinned frozen minority digest, exact canonical challenge bytes and genuine Ed25519 signature. It invokes native SAPPHON-324 `observe`, which serializes and rechecks replay, minority ancestry, expected ledger head and frozen-minority continuity before appending a durable hash-linked receipt.
- Outputs distinguish valid source-owned signed challenge consumption from genuine issuer independence. `issuer_independence=UNVERIFIED` always. Direct invocation of the legacy SAPPHON-324 `observe` is still possible; this phase does **not** claim it globally enforces issuer signatures on all historical CLI paths.

## Adversarial qualification
- CI creates a real issuer Ed25519 key, another attacker Ed25519 key and synthetic hash-valid predecessor receipt histories. Across A/B rewrite and original C survival, two distinct issuer-signed challenges are admitted exactly once.
- Tests duplicate replay, different private key signing a legitimate issuer challenge, substitution of issuer public key against a retained fingerprint, tampered frozen minority fingerprint, stale expected highwater and rewritten original C minority.
- Key fingerprints and frozen checkpoint pins are caller-controlled in this qualification. The same controller who can replace the source, private key and trusted expected fingerprints can produce a new locally consistent challenge set that passes local structural checks.

## Trust boundary
- Signature verification authenticates possession of the signed issuer private key *relative to the caller-supplied pinned public key*. It **does not** authenticate that issuer as an independent organization, externally protected custodian or separately trusted operator.
- Historical SAPPHON-319 synthetic rows remain structural fixtures; Ed25519 authentication is newly exercised for the **issuer challenges only**. This is not a distributed atomic protocol, protected hardware timestamp, external nonce service, independent key custody, quorum or recovery.
- Every successful output retains `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`.

`{{i}} .dlw`

The past retains a frozen minority. The present demands a signed, bound challenge. The future refuses to promote a locally controlled issuer to independent witness.
