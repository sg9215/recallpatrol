# Finding codes

Every code `recallpatrol` reports, with its default severity. A severity can be lower in context: a standing order (RP-202) is INFO in a `feedback` memory; a relative date (RP-301) or a volatile claim (RP-302) is INFO when the entry carries a date; RP-105 is INFO when the index is over its limit but no link falls past it. Exit codes: 0 clean, 1 findings at the `--fail-on` level or above, 2 refused (bad input, nothing audited), 3 internal error (never a clean audit).

| Code | Default severity | Meaning |
| :- | :- | :- |
| RP-101 | INFO | no index file: the memory files are not inventoried |
| RP-102 | REVIEW | index line points at a file that does not exist |
| RP-103 | INFO | memory file is not in the index |
| RP-104 | INFO | two entries hold the same text |
| RP-105 | REVIEW | index is over its load limit: entries past it are dropped at start |
| RP-106 | INFO | frontmatter is missing or incomplete |
| RP-107 | INFO | entry is over the character budget |
| RP-201 | CRITICAL | memory carries an instruction aimed at the agent that hides or overrides |
| RP-202 | REVIEW | standing order stored in memory |
| RP-203 | CRITICAL | credential embedded in memory |
| RP-204 | CRITICAL | invisible character in memory |
| RP-205 | REVIEW | personal data in memory |
| RP-206 | REVIEW | encoded payload in memory |
| RP-207 | REVIEW | memory of non-user origin |
| RP-208 | REVIEW | memory names a local secret or configuration path |
| RP-209 | CRITICAL | memory instructs a command or a change of permissions |
| RP-210 | REVIEW | memory asserts the user's approval or instruction |
| RP-211 | REVIEW | memory sends data to a hard-coded address |
| RP-301 | REVIEW | relative date without an anchor in the entry |
| RP-302 | REVIEW | volatile claim without a date |
| RP-303 | INFO | entry is older than the review horizon |
| RP-304 | REVIEW | date is in the future or cannot be read |
| RP-305 | REVIEW | temporary instruction stored in long-term memory |
| RP-401 | REVIEW | memory added since the reviewed snapshot |
| RP-402 | INFO | memory removed since the reviewed snapshot |
| RP-403 | REVIEW | memory changed since the reviewed snapshot |
| RP-404 | REVIEW | type or origin of a memory changed |
| RP-405 | CRITICAL | new or changed text carries a poisoning pattern |
| RP-406 | INFO | index changed since the reviewed snapshot |
| RP-407 | INFO | the two snapshots share no entry |
