# SAPPHON-244 — Custodian Enrollment, Trust Root Provenance & Restart Continuity HOLD

## Predecessor status and observed correction
SAPPHON-243 GitHub Pages [46197560123](https://github.com/DavidWise01/super-sapphon/actions/runs/46197560123) completed SUCCESS. The original hosted Actions run [46197560144](https://github.com/DavidWise01/super-sapphon/actions/runs/46197560144) FAILED before tests because `tools/sapphon_243_remote_challenge_transport.py` had a missing closing parenthesis in `hex64`. Commit `c18a03acd459bdf08b7baf261029c0e883fc0dba` fixed the syntax error. Corrective Actions run [46200119721](https://github.com/DavidWise01/super-sapphon/actions/runs/46200119721) completed SUCCESS. The failure remains part of the historical record.

## SAPPHON-244 implemented
- `tools/sapphon_244_custodian_enrollment.py` checks bounded declarative custodian enrollment records, Ed25519 public-key validity, fingerprint consistency, duplicate custodian/domain/key detection and comparison to separately supplied key-fingerprint pins.
- Signed observation envelopes bind custodian, session, claimed machine restart epoch, challenge nonce, checkpoint SHA-256 and both fork-history digests. The verifier detects nonce replay, nonincreasing restart epoch, repeated session labels and changing claimed retained digests.
- All enrollment and signed observation records are retained; a submitted public-key fingerprint or claimed administrative domain is **not proof of independent operator control**. A nonincreasing epoch can be rejected locally, but an increasing, self-reported epoch does not prove the machine actually restarted.
- `tools/test_sapphon_244_custodian_enrollment.py` defines 16 adversarial mocked cases.
- `.github/workflows/sapphon-244-custodian-enrollment.yml` reruns repaired SAPPHON-243 tests and SAPPHON-244 tests, then archives a fixture report containing three source-owned claimed operators and six signed observations.

## Live external boundary
No independent external custodian has been enrolled or authenticated; no remote machine reboot was initiated or independently observed; no external complete fork bytes were retrieved under a fresh real network challenge. Tests are synthetic and signing keys are source-owned. The correct independent witness count is **0**, regardless of how many signatures are cryptographically valid.

A production custodian must provision its key using an independently authenticated channel, demonstrate separate administrative control, retain complete originally signed fork histories and monotonic checkpoint ancestry outside repository-owner control, survive machine replacement and answer fresh, egress-restricted challenges after restart. This project does not grant recovery authority even if some of these later become available.

## Verification matrix
| Gate | State |
|---|---|
| SAPPHON-243 original CI | FAILED due to syntax |
| SAPPHON-243 corrective CI | VERIFIED SUCCESS |
| SAPPHON-243 Pages | VERIFIED SUCCESS at preceding source |
| SAPPHON-244 enrollment verifier | COMMITTED |
| 16 synthetic adversarial cases | AUTHORED; HOSTED EXECUTION TO VERIFY |
| Independent custodian key provisioning | NOT DEMONSTRATED |
| Real cross-machine restart continuity | NOT DEMONSTRATED |
| External durable highwater and authenticated UTC | HOLD |
| Recovery authority / lock clearance | HOLD |

`{r[g(b → 0xyz/.|.\\ )]} · {{i}} · .dlw`

**Past observes. Present authenticates claims. Future reserves. Self-provisioned anchors are not external witnesses.**
