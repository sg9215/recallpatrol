# Release gates - recallpatrol

Date: 2026-12-31, against the tree that the `feat/recallpatrol` branch carries.
Every gate was checked by running what it names; a test that was not run is NOT
RUN, never PASS. The verdict of this page is a local one: publication follows
only if every mandatory gate passes, and the published commit is verified again
afterwards.

| Gate | Evidence | Result |
| :- | :- | :- |
| All required files exist | `SKILL.md`, `recallpatrol.py`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE`, `references/` (2), `examples/` (13), `docs/` (RESEARCH, DESIGN, REVIEW, SECURITY_TEST_REPORT, RELEASE_GATES), `tests/` (9), `.github/workflows/ci.yml`; the staging script refuses to build a branch whose tree differs from the folder | PASS |
| Skill metadata is valid | `name: recallpatrol`, `version: 1.0.0` (semver), description on one line, 721 characters; `test_skill_frontmatter` | PASS |
| All internal references resolve | every file named in `README.md` and `SKILL.md` exists; preflight PF-08 | PASS |
| No unfinished placeholders remain | preflight PF-06; no `{…}` left by the generator (it asserts) | PASS |
| No hardcoded credentials exist | a scan of the tree with the shapes of the redaction list finds nothing; preflight PF-15 lists only a PEM header over a synthetic body; the GitHub token never enters the folder | PASS |
| No unauthorised or unexplained network behaviour | the import allow-list (no socket, no urllib), no `os.open` for writing outside `emit`; preflight PF-16 (none declared) | PASS |
| No critical or high-severity finding remains | the review's 6 HIGH are fixed, each with a regression test; the open items are documented limits (SECURITY.md, REVIEW.md) | PASS |
| All relevant tests pass | 118 tests OK on 3.10, 3.11, 3.12 and 3.13 | PASS |
| Regression tests pass | `test_regressions.py` (16) and `test_review_regressions.py` (19) inside that run | PASS |
| Documentation matches functionality | `test_docs.py`: the README transcripts are the engine's real output, the code tables equal `CODES`, every README command runs as documented, the test count matches; `pyflakes` clean | PASS |
| Installation instructions checked | none needed: `python3 recallpatrol.py --version` prints `recallpatrol 1.0.0` on 3.10 to 3.13, standard library only | PASS |
| License and attribution correct | MIT, "Copyright (c) 2026 sg9215"; every commit and the pull request carry the attribution lines | PASS |
| Dependencies and versions documented | none; Python 3.10 to 3.13 in the workflow matrix and the README | PASS |
| No known critical issue concealed | the open limits are listed in SECURITY.md: English patterns with finite forms, five benign lines still CRITICAL, a credential in an unknown shape printed by design | PASS |
| Final changes reviewed | the independent review (see REVIEW.md) and the gates above run again on the final tree | PASS |
| CI steps replayed locally | all 9 `run:` blocks of the workflow pass in order | PASS |

Not run here: the GitHub Actions run on the published commit (it starts on the
push; its real status is read afterwards and recorded in the pull request and in
the final report).
