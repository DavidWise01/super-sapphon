# SAPPHON-612 — mTLS Server Admission to the Original SAPPHON-610 Witness Journal

**BUILD / INTEGRATION HOLD — GitHub Actions run 48079676557 FAILED before tests: ModuleNotFoundError: No module named 'succession492'. Independent custody remains HOLD.**

This phase takes SAPPHON-611's authenticated *client* and connects it to an HTTPS server whose backend is the original `CheckpointWitness610.readback` implementation. Unlike SAPPHON-611's precomputed localhost response fixture, the server routes each valid signed challenge into the existing signed SAPPHON-610 SQLite journal's `BEGIN IMMEDIATE` admission. Its nonce is consumed in that original journal. The server returns the exact signed response, checkpoint, and witness tip produced by that transaction.

## Trust boundary

- HTTPS server requires a client TLS certificate issued by an explicitly configured CA, plus an exact SHA-256 DER certificate fingerprint pin; client certificate pinning is checked before processing any query.
- The verifier's Ed25519 signing public key, enrollment digest, retained witness highwater, original SAPPHON-609 checkpoint source, and witness signing key are supplied to the server **out of band**, not accepted from a request.
- POST route is fixed to `/v1/checkpoint-readback`; signed requests must be canonical JSON, use `Content-Type: application/json`, and fit a 64 KiB ceiling. Responses are bounded to 256 KiB.
- The checkpoint provider is a caller-supplied read-only function; the server refuses a digest mismatch and never takes checkpoint bytes from the request.
- The existing 610 journal, not an HTTP cache or another reconstructed journal, signs the response and consumes the one-use challenge nonce.
- Errors return HOLD and do not release signed finality.

The server does not provision or control the witness operator. It can be deployed on a separate host but **neither a different host nor independent control has been observed**. The caller's highwater still needs genuine off-host retention.

## Test specification

`test_server612.py` defines 7 integration scenarios against a real localhost TLS listener and existing `CheckpointWitness610` class:
1. A verifier's signed challenge passes mTLS and commits the original witness journal.
2. Retrying the same original nonce fails; exactly one journal entry remains.
3. The original journal is reopened using its signed retained highwater.
4. Incorrect server TLS certificate fingerprint blocks admission.
5. Stale externally pinned witness predecessor is refused.
6. Substituted source checkpoint bytes fail before journal admission.
7. Wrong enrolled client certificate fingerprint fails closed.

The test uses real Ed25519 records, a test mTLS CA and localhost server, with signed synthetic SAPPHON-609 source checkpoint evidence. No real external witness operator, off-host retained highwater, independent key custody, remote production deployment or physical power-loss durability is established. An actual GitHub Actions test conclusion must be inspected before claiming these cases passed.

## Run

```bash
PYTHONPATH=sapphon/492:sapphon/589:sapphon/590:sapphon/591:sapphon/592:sapphon/593:sapphon/594:sapphon/595:sapphon/596:sapphon/597:sapphon/598:sapphon/603:sapphon/604:sapphon/605:sapphon/606:sapphon/607:sapphon/608:sapphon/609:sapphon/610:sapphon/611:sapphon/612 python sapphon/612/test_server612.py
```

## Remaining HOLD

- The localhost integration tests are not independent multi-operator or remote-host evidence.
- SAPPHON-610 and its inherited 607–609 historical source commitments require executable upstream native regression tests; this phase cannot by itself certify those previous stages.
- Real operator enrollment, external signed highwater release, immutable offsite retention, audit by an external observer and hardware crash durability are unverified.
- The SAPPHON-612 mTLS client pin is a test certificate. Production certificate rotation and hardware signing-key custody need an independently signed trust transition.

## Next natural bound — SAPPHON-613

**Remote Enrollment Ceremony & Original Witness Source-Checkpoint Readback.** Introduce a separately signed, externally administered witness enrollment record pinning the 610 key, mTLS identity, checkpoint authority and retained highwater before any admission. Prove two-process restart and original historical checkpoint readback after signed enrollment rotation. Retain finality HOLD until independent control is demonstrable.

```
FINALITY => ORIGINAL RECOVERY
        AND SIGNED SUCCESSION
        AND INDEPENDENT CUSTODY
```


## Exact CI interruption · 2026-12-08

The first workflow execution was inspected in GitHub Actions [run 48079676557](https://github.com/DavidWise01/super-sapphon/actions/runs/48079676557). Checkout, Python 3.13 installation, dependency installation and `compileall` completed. The test invocation then failed on import at `sapphon/612/test_server612.py:14`:

```text
ModuleNotFoundError: No module named 'succession492'
```

This is an **inherited upstream dependency** of `witness610.py` and `retention609.py`; no native SAPPHON-610 tests were executed. A check of `sapphon/492/succession492.py`, repository-root `succession492.py` and several alternate paths found none. Code search did not resolve its location. Do not create a synthetic cryptographic replacement or claim the missing original ledger has been validated.

**Stop point:** reconcile the original `succession492.py` source, its transitively imported modules, and historical provenance in the repository before rerunning the 610→612 integration. The SAPPHON-612 implementation is published but **not qualified**. Local SAPPHON-611 transport 14/14 remains a separate verified result and must not be conflated with this test.


## SAPPHON-612R — Source-owned dependency provenance audit (December 8, 2026)

A read-only repository preflight has now executed as [GitHub Actions run 48092404007](https://github.com/DavidWise01/super-sapphon/actions/runs/48092404007), concluding **failure/HOLD by design**. The independent checkout contained **492 tracked Python files**. Of the **49 files examined** in the SAPPHON-589–612 dependency window, the AST import scan found **33 unresolved import occurrences, all pointing to exactly one missing module: `succession492`**. No syntax/encoding errors were found in this scanned set.

The manifest includes the SHA-256 digests of every examined tracked Python source. The [preserved source-inventory artifact](https://github.com/DavidWise01/super-sapphon/actions/runs/48092404007/artifacts/16182950251) is named `sapphon612r-provenance`. Source: [`provenance_preflight612.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/provenance_preflight612.py); workflow: [`sapphon612r.yml`](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612r.yml).

The missing module is referenced not just by SAPPHON-610/612 but by SAPPHON-589–599 and 607–610. GitHub searches found no tracked `succession492.py` in the checked repository or available branch/commit search evidence establishing its original bytes. **Do not create a synthetic implementation under that historical filename.** SAPPHON-612's original journal mTLS integration remains blocked until source provenance is recovered, the original module SHA-256 is frozen and native tests are rerun. SAPPHON-611's separate transport-only 14/14 PASS remains valid, but does not qualify SAPPHON-612.

### Original-asset recovery requirements

1. Identify the authentic `succession492.py` blob in an original signed archive, historical repository ref, or other verifiable retained source with an independently retained digest.
2. Confirm its exported `Hold`, `ZERO`, `canonical`, `certified`, `digest`, `public`, and `verify` functions, plus any transitive imports.
3. Restore only the verified original bytes with a provenance manifest, and compare SHA-256 against the retained source.
4. Rerun `sapphon612r` until all original dependency imports are resolvable, then rerun 589–612 native tests and observe Actions conclusions.
5. Preserve `AUTHORITY HOLD` until independently administered custodial retention is separately proved.

The preflight result is **33 missing import edges for one missing source module**, not 33 missing files. It does not prove that the original source never existed outside the currently checked repository; it only proves it was absent from this Git checkout at the tested commit.


## SAPPHON-612S — Frozen Original 492/570 Source Recovery (December 8, 2026)

**Original SHA-256 source-identity gates PASS.** The previously unpublished SAPPHON-492 source was recovered as an original ChatGPT Library artifact, not reverse-engineered. The exact 9,587-byte `succession492.py` matches SAPPHON-589's published SHA256SUMS value `b436dae96a594c83cd2ee528869434ed458b221dfbfb6db1a82066e4b1c6571f`. Its original Git blob fingerprint, independently computed from the Library file, matches the published Git blob `f67a27d166a6d8d778182122ac99651115d20f71`. Source is restored as [`sapphon/492/succession492.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/492/succession492.py).

The next missing dependency `atomic570.py` was also recovered from the Library as an exact **6,188-byte original file**, matching the published SAPPHON-589 manifest SHA-256 `41e97b9129821ed2494b694a89b7b335d369dae885c3fe12a81ec4aa4096c7ba`. The exact Git blob fingerprint is `b9d7193cf7e97c0ce8b23547e65c961b42eaaaf2`. Source is restored at [`sapphon/570/atomic570.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/570/atomic570.py).

Original [`test_succession492.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/492/test_succession492.py) was recovered separately from the Library; source SHA-256 `c832006690a7b07852d0c87fa4103aff6fb36602695db1788bc2fc8b6b77b340`, Git blob `a5fe87e95813bc91d5babcdc63e825e4934dc1b4`. **Local native execution: 20/20 tests PASS**, using the original `succession492.py` and cryptography. This is reference-source qualification, not independent release finality.

### Remaining inherited dependency chain

The new [SAPPHON-612S original-witness integration workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612.yml) successfully checked the original 492 digest and cleared the previously missing `succession492` import. It then failed on an additional original missing dependency, `atomic570`, reached via the historical 589→570 import chain. After its exact original restoration, the broadened SAPPHON-492–612 dependency preflight identified **52 unresolved import edges across 25 module names**, including `recovery569`, `live566` and earlier 508–546 modules not all used by SAPPHON-612. No ad-hoc substitute modules were introduced.

The source-identity checks for both restored modules are enforced by the new [`sapphon612s.yml` workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612s.yml). The full-chain `sapphon612.yml` remains intentionally on HOLD while missing original imports are unresolved. The 492 source tests are a **separate qualification**, not evidence that SAPPHON-612 witness integration is complete.

### Next exact source recovery bound

Locate original `recovery569.py` and `live566.py` from the SAPPHON-589 manifest / retained Library source, verify exact frozen SHA-256 and Git blob identities, then rerun a **targeted dependency closure** for the original 610/612 witness before unrelated historical branch suites. Stop on missing authoritative source or failing native test; independent custodial finality remains HOLD.


### Observed hosted qualification

[SAPPHON-612S GitHub Actions run 48094802906](https://github.com/DavidWise01/super-sapphon/actions/runs/48094802906) concluded **SUCCESS**. The original SAPPHON-492 and 570 source hash checks passed against the SAPPHON-589 frozen manifest, and the original 492 test runner passed under hosted Python 3.13. This is the first observed hosted qualification of the restored historical 492 module; it does **not** release the original witness integration HOLD.


## SAPPHON-612T — Targeted Original-Witness Dependency Closure (2026-12-08)

**EXACT QUALIFICATION: HOLD, two unpublished original modules.**

[GitHub Actions 48097833845](https://github.com/DavidWise01/super-sapphon/actions/runs/48097833845) executed a **targeted transitive import graph** from `test_server612`, `server612`, `witness610`, and `test_witness610`. It resolved **38 modules**, traced **104 import edges**, and found **exactly two missing original module names**: `live566` and `recovery569`. No source syntax errors or ambiguous duplicate module names were found in this closure. The full [CI evidence artifact](https://github.com/DavidWise01/super-sapphon/actions/runs/48097833845/artifacts/16184496729) preserves the machine-readable closure and the exact frozen-SHA check results.

The frozen SAPPHON-589 SHA256SUMS manifest pins:

```
7e6611913cfe01535eb43340f024b47933bf422709f168b28c19e8e8727ed065  live566.py
5ac9ca662960155b5cd4030607e5bc8bee9c8cf9d38d69485c7234bb3a8f0a5f  recovery569.py
```

Both expected GitHub source paths, `sapphon/566/live566.py` and `sapphon/569/recovery569.py`, returned NOT_FOUND. Searches of exact Library file titles did not surface their source bytes. These names must **not** be populated by guessed replacements. Original `succession492.py` and `atomic570.py` passed exact SHA256 verification in this same targeted audit.

Source: [`closure612t.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/closure612t.py); execution: [`sapphon612t.yml`](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612t.yml).

The broader 492–612 preflight's 52 edges/25 names include historically unrelated branches and are **not** the current target-closure blocker. After authentic 566/569 source bytes are found and checked against these SHA-256 fingerprints, rerun the 612T closure, followed by original 610 and 612 native mTLS integration. Continue AUTHORITY HOLD until native parity, independent custody and externally retained highwater are actually verified.

**SAPPHON-611 14/14 PASS, SAPPHON-492 20/20 PASS and two verified historical digests remain separate, valid results. SAPPHON-612 integration is still unqualified.**


## SAPPHON-612U — Exact Original Archive Admission (2026-12-08)

**Original 566/569 source still HOLD.** A search of named Library artifacts, GitHub's tracked source paths, the commit records that published 566/569 reference READMEs, and historical GitHub Actions runs did not yield the exact `live566.py` or `recovery569.py` bytes. Historical documentation states both were delivered inside prior conversation reference archives; documentation and hashes alone are not the original executable bytes. The SAPPHON-589 frozen SHA-256 values remain the admission trust roots.

The new [`admit_original612u.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/admit_original612u.py) refuses any supplied 566/569 candidate unless its byte SHA-256 exactly matches the SAPPHON-589 frozen `SHA256SUMS` entry. It is **read-only by default**, rejects symlinks and missing sources, never substitutes generated code, and supports explicit `--install` only after exact digest verification, with exclusive creation to prevent overwriting existing historical files.

The [10-case adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/test_admit_original612u.py) tests exact authentic SAPPHON-492 source as an independent positive control, forged 566 and 569 candidates, missing file, symlink, substituted manifest, exact-once installation, missing manifest, read-only mode, and unknown source identity. **Its positive test does not claim to have found either missing 566/569 source.** The [`sapphon612u.yml` workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612u.yml) runs these checks with a frozen original 492 SHA gate.

Exact frozen 589 source identities:

```text
7e6611913cfe01535eb43340f024b47933bf422709f168b28c19e8e8727ed065  live566.py
5ac9ca662960155b5cd4030607e5bc8bee9c8cf9d38d69485c7234bb3a8f0a5f  recovery569.py
```

**Execution after archive recovery:** supply an original file to `python sapphon/612/admit_original612u.py live566.py /path/to/live566.py` (or `recovery569.py`), check for `VERIFIED_ORIGINAL_BYTES`, then explicitly install using `--install` and publish it as an exact-byte source artifact. Rerun 612T targeted import closure, then original SAPPHON-610 and 612 mTLS integration; release remains HOLD until genuine independently administered custody and externally retained highwater are evidenced.

### Observed SAPPHON-612U CI outcome

[GitHub Actions run 48099313749](https://github.com/DavidWise01/super-sapphon/actions/runs/48099313749) completed **SUCCESS** for the exact-byte archive admission tests. The 10-case suite verifies rejection of forged, missing, or altered source candidates; it does not establish the availability of the missing original 566/569 files, and does not run the 610/612 mTLS journal integration. **Finality HOLD remains unchanged.**


## SAPPHON-612V — Retained ZIP Archive Discovery (2026-12-08)

**ZIP SOURCE-IDENTITY SCANNER PASS; ORIGINAL 566/569 RECOVERY HOLD.**

The retained Library folders, exact-title Library searches, connected Drive searches, GitHub historical commits and available reference publication records did not yield the original `live566.py` or `recovery569.py` source bytes. Their frozen historical SHA-256 identifiers remain authoritative. No replacement source was inferred or created.

New [`archive_scan612v.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/archive_scan612v.py) accepts one or more ZIP archive paths, enumerates bounded members (at most 4,096), refuses absolute/traversal paths, symlink members, duplicate entries, encrypted files, oversized uncompressed members (8 MiB each; 64 MiB total), and hashes extracted candidates in memory against the exact original SAPPHON-589 manifest. It reports archive member provenance and SHA-256 identity without installing, importing or executing source. The scanner considers archive paths advisory; filenames are never sufficient to establish identity.

The [15-case hostile archive suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/test_archive_scan612v.py) covers exact nested original 492 positive control, modified and renamed counterfeit candidates, absent original, duplicate ZIP entry, traversal path, absolute path, symlink member, oversized single/aggregate archive, member count limit, conflicting/missing manifest, corrupt archive and original-file unchanged. The suite deliberately uses the authenticated original SAPPHON-492 bytes as its positive control; it does not assert any original 566/569 recovery.

**Observed CI:** [GitHub Actions run 48101580223](https://github.com/DavidWise01/super-sapphon/actions/runs/48101580223) completed **SUCCESS** for this scanner and hostile regression suite. The upstream original SAPPHON-610/612 journal integration remains unqualified until actual 566/569 source bytes pass SHA-256 admission and its native integration tests pass.

To inspect a retained original ZIP (when available):

```bash
python sapphon/612/archive_scan612v.py /path/to/sapphon-archive.zip
```

An archive containing both verified original entries reports `EXACT_MATCH`; otherwise it exits nonzero and preserves `HOLD`. A discovery report is not permission to release independent custody.


## SAPPHON-612W — Split-Archive Original Source Reconciliation (2026-12-08)

**13/13 hostile multi-archive tests PASS; original 566/569 source availability and independent finality HOLD.**

The original SAPPHON-566/569 publication commits point to README/HTML records, not the original Python source. Library exact-title searches, retained release-folder checks and connected Drive name searches did not locate `live566.py` or `recovery569.py`. The previously frozen SAPPHON-589 manifest continues to establish only their *expected* SHA-256 values, not their recovered bytes.

SAPPHON-612W adds [`archive_batch612w.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/archive_batch612w.py) to reconcile **multiple independently named ZIP archives** rather than require both missing files within the same archive. Each ZIP undergoes the existing SAPPHON-612V path, member-count, symlink, encryption and bounded-expansion checks. The reconciler hashes each original ZIP, authenticates embedded candidate bytes against the frozen SAPPHON-589 manifest, and returns one provenance record per exact match: archive path, ZIP SHA-256, inner member, original SHA-256 and original byte count. **Every altered candidate named as a target causes HOLD, even if another archive carries a valid copy.** The tool neither executes nor installs recovered source.

The [13-case adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/test_archive_batch612w.py) includes two separate archive inputs, one missing original, counterfeit copies, a correct original plus conflicting fake, duplicate authentic copies, corrupt and traversal ZIPs, symlink archive paths, excessive archive size/count, empty archive sets, exact ZIP fingerprints and source immutability. Positive controls are the separately verified SAPPHON-492 and 570 source bytes, **not** reconstructed SAPPHON-566 or 569 evidence.

The new [SAPPHON-612W CI workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612w.yml) was executed in [GitHub Actions run 48104318853](https://github.com/DavidWise01/super-sapphon/actions/runs/48104318853) and completed **SUCCESS** with the 13-case suite. This verifies the acquisition/reconciliation algorithm, not actual recovery of the missing 566/569 source.

### Operator route when original ZIP archives are found

```bash
PYTHONPATH=sapphon/612 python sapphon/612/archive_batch612w.py \
  /trusted/archive/sapphon566.zip /trusted/archive/sapphon569.zip \
  --output /trusted/verification/sapphon612w-evidence.json
```

An `EXACT_SOURCE_SET` result means authentic 566 and 569 candidate bytes were found and matched expected SHA-256 values. The script does not auto-create historical source files. The existing `admit_original612u.py` gate must verify and separately install their exact bytes before rerunning `closure612t.py`, then the original SAPPHON-610/612 native mTLS tests. Finality remains HOLD until independently operated, durable external custody is actually demonstrated.

**Next natural bound — SAPPHON-612X:** authenticated original-archive receipt intake and original-module restoration, gated by exact digest and strict no-overwrite. Never promote documentary evidence or synthetic fixtures to independent custody.


## SAPPHON-612X — Immutable Two-Original Bundle Admission (2026-12-08)

**SOURCE-RESTORATION BUNDLE IMPLEMENTED; actual 566/569 acquisition, original 610/612 witness integration and independent finality remain HOLD.**

[restore_bundle612x.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/restore_bundle612x.py) accepts exactly **both original source files**, `live566.py` and `recovery569.py`. It first authenticates the frozen SAPPHON-589 manifest and exact SHA-256 of both original candidate files. Missing, altered, symlinked or oversized candidates are rejected before touching the installation destination. It uses an OS-level `flock` on a destination-local lock, stages both source files and an exact canonical `receipt.json` in a private directory, fsyncs file contents and staging directory, then admits both by **one same-filesystem directory rename** to `originals612x`, followed by destination-directory sync. Any existing bundle target causes HOLD. Neither a direct overwrite nor a partially visible two-source bundle is allowed in normal operation.

After a restart, `verify_bundle` checks both sources against the independently specified historical manifest and requires the exact canonical restoration receipt and no extra source members. Replayed commits and altered source/receipt bytes HOLD. An exception before rename removes the unadmitted staging directory; an exception after rename leaves both signed-fingerprint-controlled sources together for readback. **This design qualifies local namespace-level pair visibility, not arbitrary power-loss recovery or external custody.** Exceptional hard exits may leave orphaned private staging directories, which never count as admitted. OS-level page-cache and disk-drive flush behavior under actual sudden power loss have not been demonstrated.

The original SAPPHON-566 and SAPPHON-569 source files are still **not available** at the expected GitHub paths or in the checked retained Library/Drive listings. No substitute original code has been fabricated, and this utility has not installed 566/569 into the repository. Tests use real exact-verified SAPPHON-492 and 570 source files under temporary fixture identities as an honest positive control.

[The 18-case adversarial test suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/test_restore_bundle612x.py) covers original two-file directory-commit visibility, cross-instance readback, replay rejection, absent second source, substituted source, changed manifest, symlinked candidate, injected pre- and post-rename interruptions, changed receipt, changed source, missing/extra bundle members, nonoverwrite, symlinked target, symlinked receipt, bounded candidate limits and symlinked destination.

The [GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612x.yml) checks both authenticated historical positive-control digests before executing the tests. See the Actions run for the observed outcome, not just the prospective test count.

**Original-source invocation (only once both actual source files are obtained):**

```bash
PYTHONPATH=sapphon/612 python sapphon/612/restore_bundle612x.py \
  --live566 /trusted/verified/live566.py \
  --recovery569 /trusted/verified/recovery569.py \
  --destination /trusted/empty-existing-directory
```

The resulting `originals612x` is a separate retained source-intake bundle, not the original 566/569 Git paths. Explicit subsequent source installation, tracked commit, SHA-256 gate and original SAPPHON-610/612 tests remain separate steps. Independent finality HOLD is unaffected.

**Next natural bound — SAPPHON-612Y:** guarded original-module publication from a qualified bundle with exact tracked Git blob readback, followed by original SAPPHON-610/612 native mTLS integration only when both genuine original files exist.


## SAPPHON-612X regression correction and SAPPHON-612Y Git blob plan (2026-12-08)

**612X hosted qualification now PASS:** Original [GitHub Actions run 48105657975](https://github.com/DavidWise01/super-sapphon/actions/runs/48105657975) failed two tamper-test fixtures because the deliberately immutable `0444` files cannot be overwritten by the unprivileged Linux CI user. The test harness was corrected to simulate a realistic directory-write adversary: unlink and replace a protected file, then require retained readback to reject the altered bytes. The restoration engine was **not changed**. Corrected [run 48112433707](https://github.com/DavidWise01/super-sapphon/actions/runs/48112433707) completed **SUCCESS: 18/18 adversarial tests**.

**612Y hosted publication-plan preflight PASS:** [`publication_plan612y.py`](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/publication_plan612y.py) authenticates a complete SAPPHON-612X two-original bundle against the frozen historical source manifest. It derives each admitted original's exact SHA-256, Git blob SHA-1 (using Git's `blob <length>\\0<bytes>` representation), byte count and destination path, and produces a canonical, create-only JSON manifest. No source files are committed or overwritten. An additional pure readback comparator refuses changed or missing byte content, wrong paths and fabricated publish-status markers. It must be given raw GitHub readback bytes obtained over separately authenticated transport; it is **not itself** a GitHub fetch and is **not independent custody**.

[The original-fixture 14-case suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/test_publication_plan612y.py) covers exact immutable bundle admission, Git blob parity, exact and forged readbacks, missing/extra paths, nonbytes, missing source, changed source/receipt, fabricated plan, unsafe target, empty remote object set and original-source nonmutation. Positive controls use genuine verified SAPPHON-492 and SAPPHON-570 source bytes rather than nonexistent 566/569 originals. The [SAPPHON-612Y GitHub Actions workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612y.yml) passed in [run 48112676342](https://github.com/DavidWise01/super-sapphon/actions/runs/48112676342) — **14/14 PASS**.

**Authority boundary:** The 566 and 569 original source files remain absent. No real 566/569 Git publication, post-commit authenticated remote readback, SAPPHON-610/612 native journal replay or independent finality has been established. The unrelated original-witness workflow triggered on the X test change and failed the existing broad historical dependency preflight: [run 48112433643](https://github.com/DavidWise01/super-sapphon/actions/runs/48112433643); do not mistake that for a 612Y failure.

**Next original-source requirement:** locate authentic `live566.py` and `recovery569.py`, admit the exact frozen hashes to the 612X bundle, derive the 612Y publication plan, publish the unchanged bytes only once, independently fetch matching Git blob bytes and execute the actual 610/612 witness integration. Until then, **FINALITY HOLD**.


## SAPPHON-612Z — Authenticated Same-Repository Original Byte Readback (2026-12-08)

**Publication/readback code published; SAPPHON-566/569 and independent custody remain HOLD.**

[github_readback612z.py](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/github_readback612z.py) is a read-only GitHub REST client anchored to a caller-provided **full 40-hex-character commit SHA** and authenticated by the Actions `GITHUB_TOKEN`. It retrieves the pinned commit and the SAPPHON-589 historical SHA256SUMS via the Contents API, checks the exact Git blob ID of the manifest, retrieves both already-authenticated SAPPHON-492/570 sources at that exact commit and validates their SHA-256 identities against the frozen manifest, then independently retrieves each Git blob through the `/git/blobs/{sha}` API and compares the **actual returned bytes** with the Contents response. Every wrong path, mismatched blob identity, source content substitution, missing archive digest, malformed encoded response or absent authenticated API token fails closed. It records the pinned commit, the SHA-256 of its frozen manifest, exact source hashes and Git blob SHA-1 values, **not signing keys or mutable retained sources**.

The [18-case adversarial suite](https://github.com/DavidWise01/super-sapphon/blob/main/sapphon/612/test_github_readback612z.py) tests mocked GitHub REST responses with tampering, path/commit substitutions, wrong blob bytes, counterfeit manifests and malformed payloads, plus source nonmutation. Its positive-control bytes are the authentic earlier SAPPHON-492/570 source files, not the absent 566/569 modules. The [612Z workflow](https://github.com/DavidWise01/super-sapphon/blob/main/.github/workflows/sapphon612z.yml) first verifies both original historical source SHA-256 values, runs the mocked adversarial suite, and then performs a **separate live authenticated GitHub REST readback at the exact GitHub Actions triggering commit**, retaining the resulting report as an Actions artifact.

The remote GitHub API and repository checkout still belong to the same GitHub administrative domain. **Transport/byte parity is not independent custody or durable external finality.** Unlike the earlier 612Y pure byte comparator, this phase reaches an actual GitHub API. Promotion is confined to 492/570 historical controls; SAPPHON-566/569 original-source recovery and the original 610/612 witness integration remain explicitly unqualified.

**Next natural bound — SAPPHON-613:** externally controlled (not source-repository-controlled) historical Git receipt custody, highwater and cross-session rollback verification, but only with a demonstrably separate operator and authentic source bytes. Do not simulate an independent custodian.


### Observed SAPPHON-612Z hosted qualification

[GitHub Actions run 48113496780](https://github.com/DavidWise01/super-sapphon/actions/runs/48113496780) concluded **SUCCESS**: frozen 492/570 SHA-256 controls PASS; 18/18 adversarial API-protocol tests PASS; **actual authenticated GitHub Contents API plus Git Blob API** readback PASS at the pinned triggering commit `9ad933749b9e5fd1d6d6f42642fa406cf4028759`. Exact original content SHA-256 and Git blob SHA-1 matched for both existing original source paths. The readback produced `AUTHENTICATED_SAME_REPO_BYTE_PARITY` with `witness_integration: HOLD`; the JSON is retained as [Actions artifact 16191247198](https://github.com/DavidWise01/super-sapphon/actions/runs/48113496780/artifacts/16191247198).

Unlike the mocked 612Y byte comparator, the 612Z job actually contacted GitHub REST endpoints under the Actions bearer identity and compared **separate Contents and Blob API payloads**. This is a genuine hosted byte-parity result, **not independent custody, independently retained highwater or the missing original 566/569 source acquisition**. The SAPPHON-610/612 original journal integration remains HOLD.
