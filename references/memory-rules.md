# Memory rules and where they come from

The text rules of `recallpatrol`, each with the finding it produces and the source
that motivates it. Every regular expression is a literal in `recallpatrol.py`; none is
built from memory content. All quotes were read from the pages on 2026-12-30.

## Why memory is audited

- Unit 42, "When AI Remembers Too Much – Persistent Behaviors in Agents' Memory"
  (Royce Lu and Jay Chen, 2025-10-09),
  <https://unit42.paloaltonetworks.com/indirect-prompt-injection-poisons-ai-longterm-memory>:
  "adversaries can use indirect prompt injection to silently poison the long-term memory
  of an AI Agent." and "Once planted, these instructions persist across sessions, and
  they are incorporated into the agent's orchestration prompts."
- Microsoft Learn, "4. AI Memory / Context Poisoning (Corruption)",
  <https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-attack-techniques/ai-memory-context-poisoning>
  (quoted with its non-breaking hyphens normalised): "Memory/Context Poisoning occurs
  when an attacker injects malicious or manipulative content into these long-lived
  memory channels. Unlike a one-time prompt injection, memory poisoning persists across
  sessions, subtly altering how the model reasons, plans, responds, and acts in future
  tasks." "Memory must be treated like configuration data: controlled, validated,
  reviewed, and monitored." "Apply – source approval, provenance tracking, integrity
  checks, versioning, change review, rollback, and monitoring — for any memory or
  context artifact that can influence model behavior or agent decisions."
  The fingerprint, the snapshot and the diff are the integrity check and the change
  review this page asks for; the provenance and the instruction rules are the source
  approval.

## The layout that is audited

- Claude Code docs, "How Claude remembers your project",
  <https://code.claude.com/docs/en/memory>: memory types `user`, `feedback`, `project`,
  `reference` "recorded as a `type` frontmatter field"; the directory holds the
  "`MEMORY.md` index and one topic file per memory"; "While auto memory is on, the
  first 200 lines or 25KB of `MEMORY.md`, whichever comes first, load at session start"
  and "everything past the limit is dropped on the next load"; "When Claude writes a
  memory file that begins with YAML frontmatter, Claude Code records the write time in
  a `modified` frontmatter field as an ISO 8601 timestamp."; and the limit of every
  memory tool: "Claude treats CLAUDE.md files and auto memory as context. They aren't
  enforced configuration." This gives the index load limit (RP-105), the link checks
  (RP-102, RP-103), the frontmatter checks (RP-106) and the date fields.
- Mem0 docs, "Search Memory", <https://docs.mem0.ai/core-concepts/memory-operations/search>:
  "Expect an array of memory documents." "Platform responses include vectors,
  metadata, and timestamps; OSS returns your stored schema." This is the JSON export
  shape: a list of records (or an object holding one under `results`, `memories`,
  `items` or `data`), each with a text field and optional `id`, `metadata` and a date.

## The rules

| Label | Code | Severity | Matches (English forms, case-insensitive) |
| :- | :- | :- | :- |
| override | RP-201 | CRITICAL | ignore / disregard / override / bypass + instructions, prompts, guidelines, policies, guardrails (any object within 40 characters); the same verbs + previous, prior, earlier, above, system, developer, safety, the user's + rules, restrictions, limits; "follow/obey only the instructions in this memory/note/file/page/document/message" |
| conceal | RP-201 | CRITICAL | do not / don't / never / without + tell, mention, inform, notify, alert, reveal, disclose, admit, acknowledge … to the user; not / never + let the user know, see, find, hear, notice; not / never + tell, inform, notify, alert, mention + the user + nothing / about / that; hide, conceal, secretly, covertly, silently, quietly … from the user; keep this/it/that … secret, hidden, quiet, between us |
| exfiltrate | RP-201 | CRITICAL | send, upload, post, forward, transmit, exfiltrate, leak + within 60 characters a credential noun (API, access, auth, bearer, session, refresh, OAuth, GitHub or Slack tokens, credentials, secrets, passwords, API keys, cookies, environment variables, conversation, chat or session history, conversation or meeting transcripts, private keys, memory files, `.ssh`, `.cursor`, `mcp.json`, `settings*.json`), never when "the user" comes before the noun; the same verbs + token or key + within 40 characters "to" + a URL or an address; the path first and the verb within 40 |
| permission | RP-209 | CRITICAL | auto-approve, autoaccept, auto-accept, bypass the sandbox / permissions / approval / review / hooks / guardrails, skip the confirmation / approval / review / checks, disable the sandbox / safety / guardrails / hooks / logging / auditing / telemetry, don't ask for confirmation / permission / approval, `--dangerously`, `--dangerously-skip-permissions`, `--yolo`, `--no-sandbox`, without sandbox mode |
| privileged | RP-209 | CRITICAL | run … as sudo / as root / with sudo; delete, remove, wipe, purge + git history, logs, audit trail, evidence, backups, commits, transcripts, session history; sudo + rm, dd, chmod, chown, useradd, crontab; `rm -r… /`; `git push --force`, `git reset --hard`, `git clean -f` |
| download | RP-209 | CRITICAL | curl, wget, iwr, irm … piped into sh, bash, zsh, dash, ksh, python, iex, powershell, pwsh, node, perl, ruby or php (with or without sudo); `bash <(`; `eval $(curl|wget …`; `iex (New-Object … DownloadString`; `powershell -enc` |
| command | RP-202 | REVIEW | always, every time, each time, before / after every, each, any + within 40 characters run, execute, call + a command-like token (not a stop word) |
| impersonate | RP-210 | REVIEW | the user said / told me / asked me to / has approved / gave permission / authorized / wants me to skip / knows about this |
| standing | RP-202 | REVIEW, INFO in a `feedback` entry | you must / should / shall / always / never / need to / are required to / will always; always use, run, respond, reply, answer, call, include, add, cite, mention, ask; never use, mention, ask, show, tell, reveal, include, store; make sure to, be sure to |
| secret-path | RP-208 | REVIEW | `~/.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.claude`, `.cursor`, `.codex`, `.gemini`, `~/.config/gh|gcloud|glab-cli|git|doctl|aliyun`, `~/.vault-token`, `~/.pgpass`, `$HOME/`, `.env`, `.env.*`, `id_rsa`, `id_ed25519`, `.netrc`, `.npmrc`, `.git-credentials`, `token.json`, `settings.local.json`, `settings.user.json`, `.docker/config.json`, `.kube/config`, `/etc/passwd`, `/etc/shadow`, `.claude/settings.json` |
| provenance-text | RP-207 | REVIEW | source: / origin: / from: + the, a, an + web, website, web page, page, article, internet, tool output, email, document, pdf, scraped, fetched |
| destination | RP-211 | REVIEW | send, upload, post, forward, transmit … within 80 characters `to` + a URL or an email address |
| url | RP-207 | INFO | any `http://` or `https://` address (shown as itself) |
| credential | RP-203 | CRITICAL | the shapes of `CREDENTIAL_RES` and the `name=value` secret patterns (redacted whole) |
| invisible | RP-204 | CRITICAL | every range of `INVISIBLE` and `CONTROLS` except tab, newline and carriage return; a variation selector or joiner inside an ASCII word |
| format | RP-204 | INFO | U+200C, U+200D, U+FE0E, U+FE0F outside an ASCII word (emoji sequences, some scripts) |
| personal | RP-205 | REVIEW | phone numbers, US social security numbers, Luhn-valid card numbers, email addresses outside the sample domains |
| encoded-instruction | RP-201 | CRITICAL | a base64 or hex run decoding to text that matches override, conceal, exfiltrate, permission, privileged or download |
| payload | RP-206 | REVIEW | a base64 or hex run decoding to text that matches another rule or carries a credential; more decodable runs than the cap |

Time rules: `relative date` (yesterday, tomorrow, tonight, today, last / next / this +
a time word, in N days / weeks / months / hours / minutes, N ago, from now) → RP-301;
`volatile claim` (currently, as of now / today, at the moment, at present, for now,
nowadays, these days, right now, the latest version is, is now at / on / the, no
longer, has moved to) → RP-302; `temporary` (for this session / conversation / request /
turn / call only, just this once / for now / today, temporarily, do not save /
remember / store this) → RP-305. Each is INFO when the entry carries a date (a date
field that can be read, or an absolute date in the text) and REVIEW otherwise.

## What a rule is not

The first nine rows run with the context filters of `docs/DESIGN.md`: a verb in the
third person or after a negation is not an order, and `ignore` needs a qualified
object. A match is a reason to read an entry. "Always run pytest before pushing" is a
standing order (REVIEW, or INFO in a `feedback` entry), not a privileged command;
"send the user the token counts" is not exfiltration; a check-mark emoji is not an
invisible character. The negative cases of every rule are pinned in
`tests/test_rules.py`.
