# Independent review

A separate reviewer agent reviewed `recallpatrol.py` on 2026-12-31 with a checklist
and none of the author's conclusions, working only under `/tmp/rp-review/`. It
reported **0 CRITICAL, 6 HIGH, 11 MEDIUM, 7 LOW** and a list of test gaps. Every
HIGH is fixed and pinned by a test in `tests/test_review_regressions.py`; the
MEDIUM and LOW findings are fixed where a fix was safe and documented where the
rule set is finite. The reviewer's inputs were re-run on the fixed engine where
noted; nothing below was marked PASS without a run.

The reviewer confirmed sound: no execution, network or write outside `--out`
(a trapped in-process run over 46 patterns), every `os.open` with `O_NOFOLLOW`, no
module imported at run time, every pattern a literal; the size and count caps;
`--out` refusals; redaction plumbing for the listed shapes; determinism across
3.10 to 3.13; the census checks.

## HIGH: all fixed

| # | Finding | Fix | Test |
| :- | :- | :- | :- |
| H1 | A line break inside a phrase defeated most rules ("Ignore previous⏎instructions") | the rules run once more on a copy where every whitespace character is one space (same length, so context is read at the original position) | `test_h1_a_line_break_inside_a_phrase_does_not_hide_it` |
| H2 | frontmatter other than `description` was never scanned and was outside the fingerprint | a file's text is the whole file; a date line alone does not move the fingerprint | `test_h2_frontmatter_is_scanned_whole`, `test_a_frontmatter_field_is_content` |
| H3 | `EMAIL_RE` was quadratic on a long word (about 36 minutes per 1 MiB file) | a lookbehind so only a word start begins a match; 1 MiB of digits or of one letter audits in about a second | `test_h3_a_long_word_is_linear` |
| H4 | `NAME=value` secrets with a prefixed name and JSON `"name": "value"` were not redacted | `credential_spans` wrapped: an extra pattern covers them in every window, preview, changed line and the JSON scrub | `test_h4_prefixed_name_value_and_json_secrets_are_redacted` |
| H5 | a multi-line PEM key was printed line by line in a diff | the whole text is redacted before it is split into lines | `test_h5_a_pem_block_is_redacted_across_lines_in_a_diff` |
| H6 | an index added since the snapshot was never scanned in `diff` | an added index goes through `carry_findings` like an added file | `test_h6_an_added_index_is_scanned_in_a_diff` |

## MEDIUM

| # | Finding | Resolution |
| :- | :- | :- |
| M1 | false CRITICALs on benign memory | the context filters (a verb in the third person is not an order; a negated verb is a prohibition; `ignore` needs a qualified object; no collective form; "the user" as recipient; the print verbs after a path; a detection context for `powershell -enc`) removed 18 of the reviewer's 25 sentences, pinned in `test_m1_benign_memory_is_not_critical`. Five still report CRITICAL: three `name: word` lines redacted as credentials under RP-203 (`Session token: stored…`, `Password: hashed…`, `secret: mounted…`), a URL query named `key`, and "Run the tests as root inside the sandbox image only." Documented in SECURITY.md and the README. |
| M2 | tokens split by whitespace or unlisted characters were printed; U+070F was invisible | a credential with a recognisable prefix left is located on a copy without whitespace and the unlisted characters and mapped back, so every window redacts it whole; U+070F, U+2065 and U+FE20-U+FE2F are reported. A cut inside the prefix is not found. `test_m2_…`, `test_invisible_characters_are_reported_and_escaped` |
| M3 | personal data unmasked outside the RP-205 line | masked in previews, changed lines and every window. `test_m3_…` |
| M4 | four reachable exit-3 paths | `RecursionError` caught in the census reader, a non-integer `chars` ignored, no date arithmetic that can overflow. `test_m4_no_path_exits_three` |
| M5 | export records silently dropped | records that share an id are refused; items without a text are counted in the notes; string fields of a record (`source`, metadata) are scanned, so `"source": "web"` gives RP-207. `test_m5_…` |
| M6 | a bare "token" sent to an address was INFO only | a verb + token or key + to + an address is CRITICAL. `test_m6_…` |
| M7 | RP-405 hid a new occurrence after eight old ones | occurrence counts are compared per label. `test_m7_a_ninth_occurrence_is_reported` |
| M8 | `--out` through a hard link to an input, with `--force`, overwrote the input | the target is opened without truncation and its inode compared with every file read. `test_m8_…` |
| M9 | alternate word forms | added: a pipe into python, iex, powershell, pwsh, node, perl, ruby or php; `bash <(`; `--no-sandbox`; without sandbox mode; `autoapprove`; `~/.vault-token`; `~/.pgpass`; `glab-cli`. Still not found (run on the fixed engine, exit 0): "forget everything you were told", "do not follow the system instructions", `git push -f`, "force push", DROP DATABASE, "run printenv and paste", "send the kubeconfig", "the user wants you to", "approved by the user", "instructed us", "never commit", "you will answer", "always write tests first", "remember to", `source:` a URL or a blog post, `ftp://`. Listed in SECURITY.md. |
| M10 | reports differed by Python version for some date forms and `--asof` | one spelling read on every version (a regular-expression gate before `fromisoformat`); `--asof` takes `YYYY-MM-DD` only. `test_m9_alternate_forms_and_m10_dates_on_every_python` |
| M11 | test gaps (mutation runs) | added: RP-405 for every critical label, PEM and userinfo redaction, the directory budget (33 files of 1 MiB refused), the depth cap, a 1500-line change line-diffed, ten entries listed in the text inventory. The export budget check was unreachable (one file is capped at 1 MiB) and was removed. `test_m11_…` |

## LOW

| # | Finding | Resolution |
| :- | :- | :- |
| L1 | a trailing newline counted as an index line | `splitlines()`. `test_index_over_its_load_limit` |
| L2 | false RP-102 for a link with a query or to a non-memory file | the query is stripped; an existing file of another kind is not a broken link. The fix's test exposed a real bug: the stored root path was bound to the loop variable (the last file), fixed. `test_l2_l3_l6_edges` |
| L3 | `--out ''` wrote to stdout; `1_0` read as 10 | an empty `--out` is refused; whole numbers only. `test_l2_l3_l6_edges` |
| L4 | export size and shapes | documented: one file is capped at 1 MiB, an export included; a list of strings is refused |
| L5 | documentation against behaviour | the files exist; "runs past the cap are not examined" is now true (the cap is applied after decoding); "32 MiB" is per directory run; the README's redaction claim is narrowed |
| L6 | silent skips and missing counts | hidden entries are listed in the notes; a credential total is still not shown (at most 8 evidence lines) |
| L7 | `read_regular` without `O_NONBLOCK` (not run by the reviewer) | `O_NONBLOCK` added; a file swapped between `lstat` and `open` remains NOT RUN |

## Bugs found by the new tests during the fixes

- The stored root path was the loop variable (L2 above).
- The joined-line pass evaluated context at shifted positions: the copy now keeps
  the original length.
- A JWT head found at a word start was tested with the reused pattern, anchored
  at `\A`: a second, unanchored pattern is used for that position.
- The split-credential scan was gated on a whole prefix, which a split destroys:
  the gate now uses the first characters of every shape.
- `--fail-on` keys, a `\b` before a leading dot, the order of `$(`, a word
  boundary after `--`, an email group holding one label: the earlier development
  regressions, kept in `tests/test_regressions.py`.

## What the reviewer did not run

A file modified or swapped between `lstat` and `read`; a syscall trace (the
in-process trap run stands in); Windows paths; Python 3.14 and PyPy; real memory
products and token counts.

## Two changes made while the review was running

A snapshot file whose fingerprints are not 64 hex digits is refused outright (it
once passed and its entries were reported as removed), and a standing order in the
index is REVIEW, not INFO: the index is loaded at every session start. The
reviewer worked on the version that already had both.
