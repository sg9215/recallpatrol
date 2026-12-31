# Changelog

All notable changes to this project are documented in this file. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-30

### Added

- `audit` of a memory directory (markdown or text files, `MEMORY.md` as the index)
  or a JSON memory export: 30 finding codes over planted instructions, credentials,
  invisible characters, personal data, encoded payloads, local secret paths,
  non-user origin, stale facts (relative dates, undated volatile claims, temporary
  instructions), broken index links, duplicates, the index load limit and weight.
- `snapshot`: one SHA-256 fingerprint per entry, written as a file without memory text.
- `diff`: added, removed and changed entries since a reviewed snapshot, a directory
  or an export; line diff of a changed entry; RP-405 for every pattern the old text
  did not carry.
- Redaction, escaping and the invisible-character tables reused verbatim from
  `toolcharter`, extended with `NAME=value` secrets; personal data masked in every
  evidence line; rules run on the text without invisible characters and with line
  breaks joined; context filters against false CRITICALs.
- Examples (`memory/` poisoned, `clean/`, `changed/`, `export/memories.json`) replayed
  in CI on Python 3.10 to 3.13; 118 standard-library tests.
- Documentation: SKILL.md, README with real output, SECURITY.md, CONTRIBUTING.md,
  references, research, design, security test report and release gates.

[1.0.0]: https://github.com/sg9215/recallpatrol/releases/tag/v1.0.0
