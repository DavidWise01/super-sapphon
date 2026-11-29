# SAPPHON-267 — Three Signed Checkpoints, Missing Middle Epoch & History Conservation HOLD

## Verified predecessor
SAPPHON-266 final [Actions 46278350186](https://github.com/DavidWise01/super-sapphon/actions/runs/46278350186) and [Pages 46278349649](https://github.com/DavidWise01/super-sapphon/actions/runs/46278349649) completed SUCCESS at `d45be077ea7ae63d7e64839cb05c9e3b2d25f4d8`.

## Implementation
- `tools/sapphon_267_three_checkpoint_chain.py` validates caller-supplied source-owned Ed25519 graph checkpoint envelopes, pinned signer identities, challenge nonces and exact claimed epoch sequence 7 → 9 → 11.
- Both adjacent dual-signed continuity declarations must bind the exact complete bytes of their endpoint envelopes and both signer pins. A valid older and newer endpoint cannot substitute for a missing epoch-9 checkpoint, and a direct 7 → 11 transition is not an authorized replacement for the required intermediate link.
- Every available checkpoint and every link attempt is preserved in an append-only forensic inventory, including malformed signatures, duplicate epochs, missing links, altered ancestry claims, replay and attempted skip transitions.
- The epoch-11 checkpoint is compared against the complete SAPPHON-264 source-owned signed eight-edge ancestry graph, historic contradiction inventory, signed receipts, and both full remote HTTPS synthetic SAPPHON-241 fork readbacks. A restored epoch-7 snapshot is found missing E → G and F → G, the original A signed contradiction, and the G receipt.
- `tools/test_sapphon_267_three_checkpoint_chain.py` defines 16 adverse cases, including missing epoch 9 with both endpoint signatures intact. `.github/workflows/sapphon-267-three-checkpoint.yml` executes all cases on a hosted runner and archives both the full signed-chain and absent-middle forensic evidence JSON for 30 days.

## Strict limitations
All three signers, trust pins, epoch claims and alleged custody states come from the same **source-owned synthetic** test process. Valid Ed25519 signatures and intact chain relationships establish only cryptographic correspondence to the supplied keys. They do not demonstrate independent third-party custody, externally anchored monotonic time, a real physical restart, or protection from common-administrator rollback of every retained checkpoint and continuity record.

Both complete fork histories are source-owned SAPPHON-241 synthetic examples and do **not** constitute independent custody of the complete original signed SAPPHON-230 fork histories. A missing middle checkpoint is detected relative to a supplied trusted expected epoch sequence, not by an independently authenticated external custodian.

**Independent witnesses = 0; reconciliation = NO_WINNER_SELECTED; recovery_authorized = false; lock_cleared = false; decision = HOLD.**

## Qualification matrix
| Gate | Result |
|---|---|
| SAPPHON-266 final Actions and Pages | VERIFIED SUCCESS |
| SAPPHON-267 verifier / 16 regression cases | COMMITTED |
| Hosted 7 → 9 → 11 chain qualification and missing epoch test | CONFIGURED; EXECUTION TO VERIFY |
| Signed middle checkpoint replay / removal detection | IMPLEMENTED |
| Complete synthetic fork readback | REQUIRED |
| External independent custody / durable highwater | NOT ESTABLISHED |
| Recovery / fork selection / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes the full signed path. Present conserves every link and catches absent retention. Future reserves. Two endpoints cannot prove the missing middle.**
