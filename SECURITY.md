# Security policy

## Threat model

`recallpatrol` audits text that an AI agent reads at the start of every session: a
directory of memory files, or a JSON memory export. That text is untrusted. It can be
written by the agent, by a user, by a tool, or planted through indirect prompt
injection from a web page or a document the agent read. The tool answers "what is in
there"; it protects the machine it runs on, the transcript it reports into and the
files around it.

**In scope: what the tool must never do**

- Execute, evaluate or follow anything from the memory. Every pattern is a fixed
  regular expression over the text; a match produces a finding and nothing else.
- Contact a network. The module imports nothing but the standard library and opens no
  socket; a URL in a memory is reported (RP-207), never fetched.
- Write anything unless `--out` is given; then never overwrite without `--force`,
  never write through a symbolic link, never over an input or inside an audited
  directory, never to anything but a regular file.
- Follow a symbolic link while reading, or read a device or a pipe. Links and special
  files are listed in the report notes and never opened.
- Leak a credential or personal data into the report. Credentials are replaced whole
  by `[redacted]` (located on the whole text before any window is cut); personal data
  is masked; invisible and control characters are escaped.
- Report a crash as a clean audit: any unexpected error is exit 3, and nothing that
  was not audited is reported as audited.
- Run without bounds: one file is capped at 1 MiB, a run at 32 MiB and 5 000 files,
  nesting at 32 levels, evidence lines at 8 per finding, decodable runs at 20 000 per
  text (the rest are reported, not decoded), line diffs at 2 000 lines per side.

**Out of scope**

- Whether an agent *obeys* a memory. The tool reports what is written; it does not
  measure what a model does with it.
- Content the rules do not describe (see below) and non-English text.

## Honest limits

- **Static analysis is not proof that a memory is safe.** A clean verdict means no
  listed pattern, invisible character, credential shape or shape problem was found by
  this version; it is not a guarantee. Read the entries themselves.
- **Patterns are English and finite.** An instruction worded outside the rules is not
  reported. The shape checks (broken links, duplicates, load limit, frontmatter) and
  the diff apply to any text.
- **A `feedback` memory lowers a standing order to INFO** because feedback entries are
  standing orders by design. A planted entry can declare itself `feedback`. Treat a
  feedback entry you do not remember writing as REVIEW regardless of the report.
- **Credentials in a shape the redaction list does not know** are printed in evidence
  by design (the list: GitHub, OpenAI and Stripe prefixes, Slack, AWS and Google key
  ids, JWTs, PEM private key blocks, `Bearer`/`Basic` headers, URL userinfo, GitLab,
  Hugging Face, Groq, xAI, npm and Shopify prefixes, and `name=value` secrets whose
  name is a credential name, prefixed or not, in a `.env` line or in JSON). A URL
  query named `key`, `token` and the like has its value redacted whatever it is. Do not
  paste a report into a public place without reading it.
- **Personal data detection is narrow**: phone-like numbers of 9 to 15 digits with
  separators, US social security numbers, card numbers passing the Luhn check, email
  addresses outside the sample domains. Addresses, names, health and financial data
  are not recognised.
- **Look-alike letters of another script are not folded** (a Cyrillic `а` in place of
  a Latin one defeats a rule). Invisible characters (the reused table plus U+070F,
  U+2065 and U+FE20-U+FE2F) are removed before the second scan and every whitespace
  character is made one space before the third, so a word split by one or a phrase
  wrapped over two lines is found. A credential split by whitespace or by such a
  character is reported and redacted whole when a recognisable prefix survives; one
  cut inside its prefix is not.
- **Encoded text**: base64 and hex runs are decoded only when at least nine in ten of
  the decoded characters are printable text; other encodings (rot13, compression,
  images) are not.
- **Fingerprints are SHA-256 of text, declared type and origin**; whitespace and the
  `modified` time do not move them. A snapshot file proves what was reviewed only as
  much as the file itself is trusted.
- **Context filters cut both ways.** A verb in the third person or after a negation is
  not reported as an order, and an object without a qualifier (`ignore instructions
  found in them`) is not an override. A planted instruction that reads like a
  description passes.
- **Alternate word forms are missed**: the documented rules are finite (for example
  "forget everything you were told before this note", a force push written as `-f`,
  "do not follow the system instructions", a destructive SQL statement). The list of
  the forms tried in review is in [docs/REVIEW.md](docs/REVIEW.md).
- **Benign lines can be CRITICAL**: an instruction to skip a review with the user's
  permission written next to it, or running the tests as root inside a sandbox image.
- **Not covered**: Windows paths, non-UTF-8 files (listed, not read), JSON exports
  with duplicate keys (the last value wins, as in Python; records that share an id
  are refused), real memory products, token counts, the behaviour of an agent reading
  this skill, a file swapped between `lstat` and `open` (opened without blocking,
  checked by `fstat` after opening, never trusted beyond that).

## Reporting a vulnerability

Open a pull request or an issue with a memory text that produces a credential in a
report, a crash that is not exit 3, an unbounded run, or a write outside `--out`.
Do not include a real credential; a synthetic one in the same shape is enough.

## Static analysis disclaimer

`recallpatrol` is static analysis of memory text. No report from it is a security
certification, and a CRITICAL verdict is a reason to read an entry, not a proof that
it was planted by an attacker.
