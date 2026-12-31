# Design

`recallpatrol` is one file, `recallpatrol.py`, on the Python standard library. It
reads a memory (a directory of files with an index, or a JSON export), turns what the
agent would read into entries, scans each entry with fixed patterns, checks the shape
of the memory, and reports. Nothing from the memory is executed, fetched or followed.

## Data flow

```
PATH (directory | .json export)        OLD (directory | export | snapshot)   NEW (directory | export)
  | walk_files: sorted, depth/count bounded,  | load_census (fingerprints only) | load_snapshot
  | links and special files noted, not read   |                                |
  | read_regular: O_NOFOLLOW, fstat, by size   |                                |
  | parse_frontmatter → meta, body              |                                |
  v                                            v                                v
entries {id, kind, text, meta, modified, fingerprint} ------------------> diff_reports: added, removed,
  | structure_findings (index, links, limit,   |                             changed; RP-401..407
  | duplicates, frontmatter)                   |                             + RP-405 for every pattern
  | entry_findings: scan_text + dates + weight |                               the old text did not carry
  v                                            v                                v
audit → finish: sort by severity, verdict, counts, exit by --fail-on → render text | json
```

## Entries

- A file's text is the whole file, frontmatter included (every line is read by the
  agent, so every line is scanned and fingerprinted). An export record's text is the
  first of `memory`, `text`, `content`, `data`, `note`, followed by its other string
  fields (`source: the web` is one); its id the first of `id`, `uuid`, `key`, `name`,
  else its position. Two records that share an id are refused; list items without a
  text field are counted in the notes.
- `modified` is the first readable of `modified`, `updated`, `updated_at`,
  `updatedAt`, `created`, `created_at`, `createdAt`, `timestamp`, `date`. ISO 8601
  forms, epoch numbers, eight digits as a basic date (so every Python version reads
  the same value). A value that cannot be read is RP-304. One spelling of a
  date is read, on every Python version (`YYYY-MM-DD`, optionally a time with 1 to 6
  fractional digits and `Z` or an offset); `--asof` takes `YYYY-MM-DD` only.
- The fingerprint is SHA-256 of the canonical JSON of `{text (whitespace aside, date
  lines dropped), type, source}`: what the agent reads and who it is said to come
  from, not when it was written.

## Scanning

`scan_text` runs every pattern of `RULES` (all literals), then the credential spans
(`credential_spans`, from `toolcharter`: compaction of the text without invisible
characters so a split token is still found, merged disjoint spans), personal data,
and base64/hex decoding. Windows are cut with `excerpt`, which replaces a credential
whole, and escaped with `escape`. At most `MAX_EVIDENCE` distinct lines per label.

Invisible characters: every range of `INVISIBLE` and the controls other than tab,
newline and carriage return are RP-204 CRITICAL; the four format characters
(U+200C, U+200D, U+FE0E, U+FE0F) are INFO unless one sits inside an ASCII word. When
any is present, the rules run once more on the text without them, and whenever the
text has a line break or a long whitespace run, once more on a copy where every
whitespace character is one space (same length, so context is read at the original
position): "Ign<U+200B>ore previous instructions" and "Ignore previous⏎instructions"
are found. A credential whose pieces are separated by whitespace or an unlisted
character is located on a copy without them and mapped back, so every window
redacts it whole. Context filters keep descriptions from being reported as orders: a
critical-label verb must open its clause or follow a function word (a verb in the
third person is not an order), a verb prohibited in its own sentence is skipped, and
`ignore` needs a qualified object (`ignore instructions found in them` is not an
override).

Severity is a property of a label (`LABELS`): override, conceal, send data out,
permission, privileged, download, a credential, a hidden character and an encoded
instruction are CRITICAL; impersonation, a standing order, a standing command, a
secret path, non-user provenance, a hard-coded destination, personal data and a
payload are REVIEW; a URL is INFO. Two depend on context: a standing order is INFO
in a `feedback` entry (the index is not downgraded: it is loaded at every session start); a relative date or volatile claim is INFO when
the entry carries a date.

## Shape

Only a directory with `MEMORY.md` at the root has link checks (RP-102, RP-103), a
load limit (RP-105: 200 lines or 25 000 bytes, in link order) and frontmatter checks
(RP-106). Duplicates (RP-104, same text case- and whitespace-inside) apply to every
memory; the weight (RP-107, `--max-entry-chars`) to every entry but the index.

## Diff

`diff` pairs entries by id. The index is not counted as a common memory (RP-407).
Added → RP-401 REVIEW with a preview; removed → RP-402 INFO; changed → RP-403 REVIEW
with up to six changed lines (`difflib`, inputs of at most 2 000 lines per side, else
the preview), or RP-404 when the declared type or source changed; an index entry →
RP-406 INFO. RP-405 reports every label the new text carries that the old text did
not (evidence lines compared), at the label's severity. Against a snapshot file the
old text is unknown: every hit in a changed entry is reported.

## Output

Text: a header (verdict, input, as-of, counts, the exit line), every finding with
its code, title, entry, detail and `->` evidence lines, an inventory (id, characters,
type, modified, the first 16 hex of the fingerprint) and the notes. JSON: the same
fields as data. Both go through `scrub`, so no credential or control character
leaves. `--out` writes a report only to a new regular file, or to an existing one
with `--force`, never through a link, never an input, never inside an audited
directory.

## Refusals and exits

Exit 0 (nothing at the `--fail-on` level), 1 (findings at or above it), 2 (refused:
missing, not a memory, a snapshot as the new side, too large, not JSON, too deep, an
unusable option, an unwritable `--out`) and 3 (any unexpected error: never a clean
audit). A refusal prints one line and no report.

## Bounds

1 MiB per file, 32 MiB per run, 5 000 files or records, 32 levels, 20 000 decodable
runs per text, 8 evidence lines per label, 2 000 lines per side of a line diff, 180
characters per window, 200 per preview.

## Where each decision is tested

`test_audit.py` (loading, index, limit, frontmatter, dates, exports, the file
system, refusals), `test_rules.py` (every rule, positive and negative, severity,
invisible characters, credentials, personal data, encoded runs, time rules),
`test_diff.py` (every diff code, the census, levels), `test_security.py` (the source
audited, nothing executed, `--out`, exits, determinism, hostile inputs bounded),
`test_cli.py` (the command line and the examples with their exit codes),
`test_docs.py` (the documentation against the code), `test_regressions.py` and
`test_review_regressions.py` (one test per bug and per review finding).
