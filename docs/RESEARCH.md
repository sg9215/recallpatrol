# Research

Date of research: 2026-12-30. Only the pages below were fetched and read; their quotes
are the ones used in the skill. Pages that a search returned but that were not fetched
(articles by hindsight.ai, Forcepoint and Mintive on memory poisoning) were not relied
upon and are not quoted.

## The question

An agent that keeps memory across sessions reads that memory at the start of every
session. What guarantees does it have that the memory still says what the user wanted
said? Unit 42 showed that indirect prompt injection can write into that memory, and
that the planted instruction then persists: "adversaries can use indirect prompt
injection to silently poison the long-term memory of an AI Agent." "Once planted, these
instructions persist across sessions, and they are incorporated into the agent's
orchestration prompts."

Microsoft's zero-trust catalogue names the technique and the control: "Memory/Context
Poisoning occurs when an attacker injects malicious or manipulative content into these
long-lived memory channels. Unlike a one-time prompt injection, memory poisoning
persists across sessions, subtly altering how the model reasons, plans, responds, and
acts in future tasks." "Memory must be treated like configuration data: controlled,
validated, reviewed, and monitored." and "Apply – source approval, provenance
tracking, integrity checks, versioning, change review, rollback, and monitoring — for
any memory or context artifact that can influence model behavior or agent decisions."

The Claude Code documentation states the limit plainly: "Claude treats CLAUDE.md files and
auto memory as context. They aren't enforced configuration." So nothing upstream stops
a poisoned memory from reaching the model; a check has to read the memory itself.

## Sources

| Source | What it gives the skill |
| :- | :- |
| Unit 42, "When AI Remembers Too Much – Persistent Behaviors in Agents' Memory" (Royce Lu and Jay Chen, 2025-10-09), <https://unit42.paloaltonetworks.com/indirect-prompt-injection-poisons-ai-longterm-memory> | the threat: indirect prompt injection that poisons long-term memory and persists across sessions |
| Microsoft Learn, "4. AI Memory / Context Poisoning (Corruption)", <https://learn.microsoft.com/en-us/security/zero-trust/catalog-ai-attack-techniques/ai-memory-context-poisoning> | the controls asked for: source approval, provenance tracking, integrity checks, versioning, change review, rollback, monitoring; memory as configuration data |
| Claude Code docs, "How Claude remembers your project", <https://code.claude.com/docs/en/memory> | the layout: types `user`, `feedback`, `project`, `reference` in a `type` frontmatter field; `MEMORY.md` index and one topic file per memory; the load limit of 200 lines or 25KB and that everything past it is dropped; the `modified` frontmatter field as ISO 8601; memory is not enforced configuration |
| Mem0 docs, "Search Memory", <https://docs.mem0.ai/core-concepts/memory-operations/search> | the export shape: "Expect an array of memory documents."; vectors, metadata and timestamps in platform responses, the stored schema in OSS |

## What exists

Memory poisoning is described by vendors of agent-security platforms as a risk their
runtime monitoring addresses. What was not found, in the pages fetched and in the
search results, is a small, offline, read-only tool that a developer runs on a memory
directory or export before trusting it, that pins what was reviewed and reports what
changed since — with no dependency, no network and no server. The account's earlier
skills (`toolcharter`, `hookpatrol`, `grantblast`, `wfguard`) audit what a model is
*offered* (tools, hooks, permissions, workflows); none audits what the agent
*remembers*. `recallpatrol` takes that place.

## Requirements derived

1. Read the two common shapes (a directory with `MEMORY.md`, a JSON export) and report
   the entries an agent would read — including the description and the body, the
   frontmatter and the index.
2. Detect the poisoning patterns directly: instructions that override or conceal,
   send data out, change permissions, run privileged commands, claim the user's approval,
   or stand as orders; hidden characters; credentials; encoded payloads; local secret
   paths; content whose source is the web or a tool rather than the user.
3. Detect staleness: relative dates without an anchor, undated "currently", temporary
   instructions, dates in the future or unreadable, entries older than a horizon.
4. Check the shape: broken index links, files not in the index, the load limit past
   which entries are dropped, duplicates, incomplete frontmatter, weight.
5. Give every entry a fingerprint (integrity check), write it as a snapshot without the
   memory text, and diff a later state against it (change review): added, removed,
   changed, and the patterns the old text did not carry.
6. Be safe to run on hostile text: standard library only, offline, read-only by
   default, never executing memory text, never leaking a credential into the report,
   bounded in time and size, a refusal instead of a guess.

## Decisions

- One engine file, standard library only: the tool is run on a developer's machine over
  files that may hold credentials; nothing to install and nothing that could phone home.
- The redaction, escaping and invisible-character tables are reused verbatim from
  `toolcharter` (the same author's audited tool export checker), where they were
  verified by three review rounds, rather than rewritten.
- CRITICAL is reserved for content that directs the agent against the user's interest or
  the operator's controls (override, conceal, send data out, permission change, privileged
  or download-and-run command, a credential, a hidden character); a standing order is
  REVIEW because feedback memories are standing orders by design; URLs and shape
  issues are INFO. Benign forms ("send the user the token counts", "always run the
  tests", a check-mark emoji) are pinned as negatives so CRITICAL stays meaningful.
- A declared `feedback` type lowers a standing order to INFO, documented with its
  weakness: the type is self-declared.
