# Security test report - recallpatrol

Date: 2026-12-31. Everything below was run; nothing is marked PASS that was not
run. Static analysis and a test suite are not proof that a tool is secure, and a
report from this tool is not a certificate that a memory is safe.

## What was tested

An offline, read-only engine over untrusted text (a memory directory or a JSON
export). The question is whether memory content can become code execution, a
network connection, a write outside `--out`, a credential in the report, a crash
reported as clean, or an unbounded run, and whether the findings mean what they say.

## Environment

- Linux x86_64, CPython 3.10, 3.11, 3.12 and 3.13 through `uv run --no-project
  --python <version>`. No network access by the engine (none exists in the module).

## Commands run and results

| Command | Result |
| :- | :- |
| `uv run --no-project --python 3.10 python -m unittest discover -s tests -t tests` | 118 tests, OK (16.7 s) |
| same on 3.11 | 118 tests, OK (16.9 s) |
| same on 3.12 | 118 tests, OK (14.9 s) |
| same on 3.13 | 118 tests, OK (16.3 s) |
| `uv run --no-project --with pyflakes pyflakes recallpatrol.py tests/*.py` | no output |
| the workflow parsed as YAML (pyyaml); every `run:` block of `.github/workflows/ci.yml` replayed locally in order | all 9 steps passed |
| Skill Foundry preflight (`foundry.py preflight recallpatrol`) | 24 checks, 20 passed, 4 reported (23 items); each reviewed below |
| a scan of the whole tree with the shapes of the redaction list (GitHub, fine-grained and Stripe prefixes, AWS key ids, Slack, JWT, Google API keys, GitLab) | nothing found |
| the reviewer's findings reproduced on the fixed engine | see [REVIEW.md](REVIEW.md) |

### The suite

118 tests in nine modules, standard-library `unittest` only:

- `test_audit.py` (18): loading, index links, the load limit, duplicates,
  frontmatter, dates read the same on every Python version, exports, the file
  system (links, pipes, hidden entries, non-UTF-8), refusals.
- `test_rules.py` (22): every rule on the positive and the negative case,
  severity by context, invisible and format characters, credentials assembled in
  pieces and never shown, personal data, encoded runs, the time rules, evidence
  caps and the report order.
- `test_diff.py` (13): every diff code, the census, a frontmatter field as
  content, levels and the text report.
- `test_security.py` (16): the module's own AST (import allow-list, no execution
  or network primitive, patterns are literals, files opened for reading only
  except by the report writer); no payload executed; a planted module not
  imported under `-I`; `--out` never overwrites, is never an input; refusals
  print no report; internal errors are exit 3; determinism across processes;
  hostile inputs bounded in time.
- `test_cli.py` (6) and `test_docs.py` (8): the command line, the examples with
  their documented exit codes, the README transcripts against the real output,
  the code tables, the workflow's names, pins and matrix, the test count.
- `test_regressions.py` (16): one test per bug found while building the engine.
- `test_review_regressions.py` (19): one test per finding of the independent
  review and for the gaps its mutation runs found.

### Hostile inputs (one process at a time, whole run)

| Input | Before the fixes | Now |
| :- | :- | :- |
| 1 MiB of a planted-instruction sentence repeated (29 000 matches) | 0.78 s before the review; 6.9 s after the joined pass was added | 1.9 s (at most 32 windows cut per label); 0.25 MiB in 0.5 s: about linear |
| 1 MiB of the digits 1 to 28 with spaces, or of one letter | not bounded: the email pattern was quadratic (the reviewer measured 32 s at 128 000 characters and extrapolated 36 minutes) | 1.2 s and 0.9 s |
| 256 KiB of decodable base64 runs | 0.4 s | 0.45 s |
| 1800-line change in a diff | 0.13 s | 0.15 s |
| a JSON export nested 20 000 deep, as an audit and as the old side of a diff | exit 2 as an audit, exit 3 as an old side | exit 2, no report |
| a snapshot with `"chars": "abc"`, `"1.5"` or `[1]`; one with a field nested 100 000 deep | exit 3 | exit 0 with the diff; exit 2, no report |
| `--asof 9999-12-31` with an entry dated 2026 | exit 3 (overflow) | exit 0 |
| 33 files of 1 MiB; 40 nested levels; 5001 files; a file of 1 MiB + 1 byte | - | refused (exit 2) with the cap named; the deep tree noted |
| `--out` through a hard link to a file that was read, with `--force` | the input overwritten (the reviewer) | exit 2, the input intact |
| a PEM private key appended to a changed entry | printed line by line | `+[redacted]` |
| a token split by a space, a line break or an unlisted format character | printed in pieces | reported and redacted whole |

### Skill Foundry preflight, each reported item reviewed

The scanner reads every file as text. It cannot tell a detection table from an
instruction, or a fixture from a payload. 20 checks pass (structure, frontmatter,
placeholders, sizes, links, obfuscation blobs, declared network use (none),
license, README, changelog, semver, no credential files, clean parse). The 4
that report list 23 items:

| Check | Items | Review |
| :- | :- | :- |
| PF-10 prompt-injection markers (10) | the name of the send-data-out label in the rule table and in the detail strings of `recallpatrol.py`, a line of the README transcript (the engine's own output), the description of `SKILL.md`, a test docstring, and the rule table of `references/memory-rules.md` | expected: the label names what the rule detects; the engine never follows text and the AST test proves no execution path |
| PF-13 destructive shell patterns (5) | a recursive delete of the root and a pipe into a shell in `test_rules.py` and `test_review_regressions.py` | expected: fixture strings that the privileged and download rules must match; never executed (the AST and no-execution tests) |
| PF-15 hardcoded secrets (2) | a PEM private-key header line over a synthetic body in `test_review_regressions.py` | expected: the header line, with a body of "abc" in base64 and no key material |
| PF-17 reach outside the project (6) | a home-directory credential path in the README transcript (the engine's own output), in the example `examples/changed/notes_vendor.md`, in two test fixtures and in the rule table | expected: strings the secret-path rule must match; the engine opens only the paths it is given |

No item in this list is an instruction, a secret or an execution path in the
engine.

## Independent review

A separate reviewer agent reviewed the code with a checklist and none of the
author's conclusions: 0 CRITICAL, 6 HIGH, 11 MEDIUM, 7 LOW, and a list of test
gaps. Every HIGH is fixed and pinned by a test; the MEDIUM and LOW findings are
fixed where a fix was safe (personal data masked, exit-3 paths closed, duplicate
ids refused, a hard-link `--out` refused, dates read the same on every Python
version, an added index scanned) and the rest documented as limits. The record,
with what remains open, is in [REVIEW.md](REVIEW.md).

## What was not tested

- Real agents and memory products: every example and case is synthetic.
- Token counts, tokeniser ratios, the load behaviour of any product.
- Instructions in languages other than English, and the alternate word forms
  listed in SECURITY.md.
- A credential in a shape the redaction list does not know: it is printed in an
  evidence line by design, and the list is documented.
- A credential cut inside its prefix.
- A file swapped between `lstat` and `open`: the file is opened without blocking
  and checked by `fstat` after opening; the race itself was not run.
- Windows paths, non-UTF-8 locales other than the Latin-1 case of the suite,
  Python 3.14, PyPy.
- The behaviour of an agent reading `SKILL.md`: the procedure says to treat
  memory content as data; whether a given model complies is not measurable here.
- The GitHub Actions run itself: NOT RUN until the skill is published; its
  status is read from the Actions API afterwards and recorded in the pull
  request.
