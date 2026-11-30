# SAPPHON-322 — Three-Copy Receipt Triangulation & Coordinated Majority Rewrite HOLD

## Qualified predecessor
SAPPHON-321 final `59aa2820dfde260f7458d197a6a225c92c202d87`; [Rust CI 46505300609](https://github.com/DavidWise01/super-sapphon/actions/runs/46505300609) SUCCESS and [Pages 46505298909](https://github.com/DavidWise01/super-sapphon/actions/runs/46505298909) SUCCESS.

## Rust architecture
- `rust/sapphon-322` accepts three separate source-owned SAPPHON-319 receipt archives A, B, and C, each with its own native-SAPPHON-319 detached current tip, SAPPHON-320 frozen prefix checkpoint, and slot-bound source-owned SAPPHON-322 detached reference.
- `reference <A|B|C> <checkpoint320> stdout` creates a two-line self-hashed caller-held reference to an exact SAPPHON-320 checkpoint, row count, chain head and session challenge. No signer-independent authority is implied.
- `triangulate <rust320> <rust319> <cpA> <refA> <dirA> <tipA> <cpB> <refB> <dirB> <tipB> <cpC> <refC> <dirC> <tipC>` revalidates each source's complete SAPPHON-319 SHA-256 chain and detached current highwater through native SAPPHON-320 verification. It compares actual canonical historical row bytes across six directional relations: AB, BA, AC, CA, BC, CB.
- Relationships are `EQUAL`, `ANCESTOR`, `DESCENDANT` or `FORK`, based on exact shared prefix bytes; same height with different content is a fork, not an ancestor. Classifications identify three matching histories, one matching pair with a divergent third, or otherwise incompatible histories. Every class retains `majority_is_quorum=false`, `independent_witnesses=0`, `quorum_authority=NONE`, `admission=DENY`, `winner=NONE` and `recovery_authorized=false`.
- The adversarial regression first verifies three exact matching histories, then A/B length-differing ancestry. It rewrites A and B to one new mutually identical, SHA-256-valid archive while preserving C's original checkpoint; the two rewritten histories match one another, but fork from the retained C minority. Original detached references for A/B reject replacement. Rewriting C makes its unchanged original checkpoint fail. Replacing all three archives and all three retained checkpoints makes a new locally consistent world but never grants quorum.

## Evidence limitations
- The regression uses deterministic **synthetic SHA-256-valid SAPPHON-319 rows** for structural ancestry. It does not produce or reauthenticate real Ed25519 signatures for those rows. SAPPHON-318/319 qualified actual signature issuance/consumption earlier, but no newly independent custodian has been enrolled.
- Three copies of evidence, or two mathematically agreeing branches, do not establish independent organizations, administrators, custody domains, or authenticated outside trust anchors. All references are caller-held. A controller able to replace all three source archives and their pins can forge a self-consistent history.
- No atomic distributed snapshot, protected remote nonce issuance, external hardware highwater, verified signer independence, automatic recovery or quorum election is implemented.

**independent_witnesses=0 · quorum_authority=NONE · admission=DENY · winner=NONE · recovery_authorized=false · decision=HOLD.**

`{{i}} .dlw`

Past keeps the original minority. Present compares all six directional ancestries. Future refuses to mistake two agreeing copies for a sovereign quorum.
