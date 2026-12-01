# SAPPHON-345 — Third-Role Challenge Attestation & External Custody Provenance HOLD

## Predecessor
SAPPHON-344 final `da03d6c1e364fb28d6124603cbfa3599e793e9e6`: native Rust CI and GitHub Pages Actions successful on that exact commit. Two-key witness enrollment was qualified while independent custody remained unverified.

## Implementation
- Dependency-free `rust/sapphon-345` verifies three distinct Ed25519 public key roles: enrolling authority, enrolled witness and challenge attestor.
- An independently caller-pinned **attestation SHA-256** and attestor public-key digest are required inputs. The canonical signed attestation binds all three identities, original frozen-C SHA-256, session challenge, epoch, and immutable HOLD fields. Native SAPPHON-344 must independently accept the signed witness enrollment and signed highwater claim before SAPPHON-345 returns a comparison-only HOLD.
- A modified attestation with an unchanged outside digest fails. A substituted attestor key, collapsed signing roles, invalid Ed25519 signature, modified challenge or differing epoch fails.
- The separately supplied digest is not yet delivered by an actually independent custodian. The third key in tests is **also controlled by the CI fixture**. Thus three keys establish cryptographic role separation, not institutional independence; coordinated substitution of all keys, enrollment and outside digest by one controller remains possible.

## Verification boundary
- No external custodian or protected key manager enrolled, and no independent challenge delivery or authenticated external highwater retrieval occurred.
- The new verification stages do not change persistent ledger data, authorize challenge consumption, establish an independent witness, grant quorum, elect a winner or recover history.
- `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE`, `recovery_authorized=false`, `decision=HOLD`, `.dlw`.

## Seed poem · 3 / 6 / 9
*Three signing roles preserve the minority's ancestry.*

*Six comparisons distinguish proof of possession from proof of custody.*

*Nine temporal boundaries remain HOLD until evidence comes from beyond the controller.*

```yaml
{ PAST: FROZEN_C_ENROLLED
  [ PRESENT: THIRD_ROLE_CHALLENGE_ATTESTED
    ( FUTURE: INDEPENDENT_CUSTODIAN_DELIVERY )
  ]
}
{{i}} .dlw
INDEPENDENT_WITNESSES: 0
QUORUM_AUTHORITY: NONE
ADMISSION: DENY
WINNER: NONE
RECOVERY: HOLD
```
