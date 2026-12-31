# Contributing

`recallpatrol` is a single-file engine with the Python standard library only. Keep it
that way: no dependency, no network, no execution of memory text, no write without
`--out`. Standard library only is a property, not an accident.

## Before you open a pull request

- Run the suite on every supported version you can:
  `python3 -m unittest discover -s tests -t tests` (CI runs 3.10 to 3.13).
- Run `pyflakes recallpatrol.py tests/*.py` and fix what it reports.
- Add a test for every change, and one regression test per bug found. Never call a
  tool or contact a server from a test; never run a payload from a fixture.
- Replay the examples as CI does (`python3 -I recallpatrol.py audit examples/clean
  --asof 2026-12-30` must exit 0; `examples/memory` must exit 1 with RP-201).
- Keep `README.md` and `references/finding-codes.md` in step with the code: they are
  written by the repository's generator from the engine's real output; a test fails
  when they drift. A test that was not run must be reported NOT RUN, never PASS.
- Do not commit a credential, even a synthetic one in a recognizable prefix shape:
  build such fixtures in pieces (`"gh" + "p_" + body`) so push protection and the
  preflight stay quiet and nothing secret-shaped is ever in the repository.

## A new rule

1. Quote the source that motivates it in `references/memory-rules.md`.
2. Add the regular expression to `RULES` as a literal, a label to `LABELS` with its
   code, and a row to `CODES` when it needs a new code.
3. Test it on the positive and the negative case, with a line break, a double space
   or an invisible character inside the phrase, and assert the severity.
4. Say what it misses in `SECURITY.md`.

## A new code

Add it to `CODES`, regenerate the two generated documents, and add the severity
mapping where `LABELS` or the diff uses it.

## Static analysis is not proof

Do not describe a change as making the tool "secure": say what it detects, with a test
that shows it, and what it still misses.
