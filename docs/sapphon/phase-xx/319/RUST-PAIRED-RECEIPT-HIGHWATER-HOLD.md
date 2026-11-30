# SAPPHON-319 — Cross-Custodian Signed Receipt Ledger, Challenge Replay Highwater & Coordinated Re-signing HOLD

## Qualified predecessor
SAPPHON-318 final commit `b4a5b3606715a487d9c6e8c62078ac740c509621`; [Rust CI 46500812523](https://github.com/DavidWise01/super-sapphon/actions/runs/46500812523) SUCCESS and [Pages 46500810166](https://github.com/DavidWise01/super-sapphon/actions/runs/46500810166) SUCCESS.

## Implementation
- New standalone Rust binary `rust/sapphon-319` retains SAPPHON-318 **paired real Ed25519-signed source-owned custody receipts** in a bounded SHA-256-linked, append-only challenge history. The prior SAPPHON-315/316/317/318 qualification layers stay immutable.
- `append <registry> <expected_highwater64> <rust318> <rust317> <freeze317> <rust315> <rotation_registry> <rotation_tip> <rust316> <challenge_registry> <challenge_tip> <challenge64> <receiptA> <sigA> <pubA> <pinA> <receiptB> <sigB> <pubB> <pinB>` acquires local Linux flock, fully audits previous custody-receipt history, rejects duplicate challenge or stale expected ledger head, checks both caller-pinned signing keys and executes native SAPPHON-318 comparison (which revalidates the dual-ledger SAPPHON-317 ancestry and both actual Ed25519 signatures). Only then does it append a canonical row containing sequence, challenge, frozen dual-ledger digest, both public-key digests, two receipt digests, two signature digests and previous row hash.
- `audit <registry> [expected_head]` validates canonical sequence, SHA-256 links, challenge uniqueness and 1,024-row capacity. `capture <registry> stdout` produces a two-line self-hashed detached highwater; `readback <registry> <anchor>` requires byte-exact current highwater parity.
- Reuse of even a fully valid historic Ed25519 pair under the same challenge is rejected across process restarts. New signed pairs with distinct challenges can be appended to the same ledger. The registry does not retroactively mutate or re-sign old rows.

## Adversarial qualification
- CI creates real Ed25519 keys, a SAPPHON-315 enrollment and a SAPPHON-316 signed generation challenge. Native SAPPHON-317 freezes both ancestors; native SAPPHON-318 verifies two different source-owned receipt signatures.
- Tests persistent receipt append, exact and later highwater, repeated challenge replay, malformed row ancestry, byte-exact rollback detection against an unchanged detached anchor, signature and key substitution, and a coordinated replacement with a newly signed internally consistent world.
- Replacing the pair history and all caller-retained reference material can produce a locally consistent highwater. Keeping the original historical anchor outside the rewrite set exposes that replacement. Two signatures—even from two distinct keys—do not independently authenticate two separate operators.

## Verification boundary
- All keys, controller labels, signed receipts, and retained anchors in CI are synthetic and source-owned. No authenticated external custodian, external timekeeper, hardware monotonic challenge, atomic cross-host register, custody quorum, winner selection, quarantine release or recovery permission is implemented.
- A local Linux advisory lock handles cooperating processes only. File permissions, privileged filesystem replacement and cross-host transaction consistency are unproven. SAPPHON-319 verifies current native-318 pair receipts on append; historic entries are protected by SHA-256 structural ancestry rather than automatic re-verification of each old signature on every audit.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past retains two signed custody claims. Present rejects repeated histories under the same challenge. Future requires evidence held beyond the source controller's power to rewrite.
