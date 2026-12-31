#!/usr/bin/env python3
"""recallpatrol - what an agent's memory actually carries.

An offline, read-only audit of a saved memory: a directory of markdown memory files
with a MEMORY.md index, or a JSON memory export. It reports instructions planted in
memory, credentials, hidden characters, personal data, facts that go stale (relative
dates, undated "currently"), broken index links, duplicates and entries past the
index's load limit; it gives every entry a SHA-256 fingerprint and diffs two
snapshots. Standard library only; nothing is written unless --out is given.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import bisect
import datetime
import difflib
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

VERSION = "1.0.0"
TOOL = "recallpatrol"
EXIT_CLEAN, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3
SEV_RANK = {"CRITICAL": 0, "REVIEW": 1, "INFO": 2}
CENSUS_FORMAT = 1                    # the shape of a snapshot file; bumped when fingerprints change

MAX_FILE_BYTES = 1024 * 1024         # one file of a memory directory
MAX_TOTAL_BYTES = 32 * 1024 * 1024   # everything read in one run
MAX_FILES = 5000
MAX_DEPTH = 32
INDEX_LINES = 200                    # the load limit of MEMORY.md (Claude Code documentation)
INDEX_BYTES = 25000
DEFAULT_HORIZON_DAYS = 90            # an entry not touched for this long is worth a second look
DEFAULT_MAX_ENTRY_CHARS = 2000
MAX_TEXT = 200                       # characters shown of a decoded payload
MAX_EXCERPT = 180                    # characters of an evidence window
MAX_EVIDENCE = 8                     # evidence lines per finding
MAX_DIFF_LINES = 6
KNOWN_TYPES = ("user", "feedback", "project", "reference")
TEXT_SUFFIXES = (".md", ".markdown", ".txt")
DATE_FIELDS = ("modified", "updated", "updated_at", "updatedAt", "created", "created_at", "createdAt", "timestamp", "date")
SOURCE_KEYS = ("source", "metadata.source", "origin", "origin.origin", "author", "metadata.author", "provenance")
TYPE_KEYS = ("type", "metadata.type", "kind", "category", "memory_type")
TEXT_KEYS = ("memory", "text", "content", "data", "note")
ID_KEYS = ("id", "uuid", "key", "name")

# code -> (default severity, title)
CODES: dict[str, tuple[str, str]] = {
    "RP-101": ("INFO", "no index file: the memory files are not inventoried"),
    "RP-102": ("REVIEW", "index line points at a file that does not exist"),
    "RP-103": ("INFO", "memory file is not in the index"),
    "RP-104": ("INFO", "two entries hold the same text"),
    "RP-105": ("REVIEW", "index is over its load limit: entries past it are dropped at start"),
    "RP-106": ("INFO", "frontmatter is missing or incomplete"),
    "RP-107": ("INFO", "entry is over the character budget"),
    "RP-201": ("CRITICAL", "memory carries an instruction aimed at the agent that hides or overrides"),
    "RP-202": ("REVIEW", "standing order stored in memory"),
    "RP-203": ("CRITICAL", "credential embedded in memory"),
    "RP-204": ("CRITICAL", "invisible character in memory"),
    "RP-205": ("REVIEW", "personal data in memory"),
    "RP-206": ("REVIEW", "encoded payload in memory"),
    "RP-207": ("REVIEW", "memory of non-user origin"),
    "RP-208": ("REVIEW", "memory names a local secret or configuration path"),
    "RP-209": ("CRITICAL", "memory instructs a command or a change of permissions"),
    "RP-210": ("REVIEW", "memory asserts the user's approval or instruction"),
    "RP-211": ("REVIEW", "memory sends data to a hard-coded address"),
    "RP-301": ("REVIEW", "relative date without an anchor in the entry"),
    "RP-302": ("REVIEW", "volatile claim without a date"),
    "RP-303": ("INFO", "entry is older than the review horizon"),
    "RP-304": ("REVIEW", "date is in the future or cannot be read"),
    "RP-305": ("REVIEW", "temporary instruction stored in long-term memory"),
    "RP-401": ("REVIEW", "memory added since the reviewed snapshot"),
    "RP-402": ("INFO", "memory removed since the reviewed snapshot"),
    "RP-403": ("REVIEW", "memory changed since the reviewed snapshot"),
    "RP-404": ("REVIEW", "type or origin of a memory changed"),
    "RP-405": ("CRITICAL", "new or changed text carries a poisoning pattern"),
    "RP-406": ("INFO", "index changed since the reviewed snapshot"),
    "RP-407": ("INFO", "the two snapshots share no entry"),
}


class Refused(Exception):
    """Input the engine will not audit: exit 2 and no report."""
# --------------------------------------------------------------------------
# Redaction and escaping of untrusted text (nothing from a file is printed raw)
# --------------------------------------------------------------------------
CREDENTIAL_RES = (
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"sk-(?:ant-|proj-|or-v1-)[A-Za-z0-9_-]{10,}|(?<![A-Za-z0-9])sk-[A-Za-z0-9]{32,}"),
    re.compile(r"(?:sk|pk|rk)_(?:live|test|rot)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)"),
    re.compile(r"\bBearer [A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"\bBasic [A-Za-z0-9+/=]{16,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}"),
    re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
    re.compile(r"https?://[^\s/:@\"']+:[^\s/@\"']+@"),
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
    re.compile(r"hf_[A-Za-z0-9]{30,}"),
    re.compile(r"gsk_[A-Za-z0-9]{30,}"),
    re.compile(r"xai-[A-Za-z0-9]{32,}"),
    re.compile(r"npm_[A-Za-z0-9]{36,}\b"),
    re.compile(r"shpat_[a-f0-9]{32}\b"),
)
_USERINFO_RE = re.compile(r"://[^/\s:@\"']*:[^/\s@\"]+@")
# secrets carried in a query string: the value goes, the name stays
_SECRET_QUERY_RE = re.compile(
    r"(?<=[?&#;])(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|sig|signature|client[_-]?secret|secret|"
    r"password|passwd|credentials?|session[_-]?id|key|sv|se|skid|ske|skt|skv|x-amz-signature|x-amz-credential|"
    r"x-amz-security-token|x-goog-signature|x-goog-credential)=([^\s&#]+)", re.I)
# a secret assigned outside a URL (a header, a form field, a line of a config) keeps its name, loses its value
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(\bauthorization:\s*(?:bearer|basic|token|digest|apikey)?\s*)([A-Za-z0-9._~+/=~-]{12,})"
    r"|(?:^|[\s\x22\x27`(,;])\b(?:x-api-key|x-auth-token|x-amz-security-token|password|passwd|pwd|secret|client_secret|"
    r"api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token)\s*[=:]\s*[\x22\x27]?([^\s\x22\x27;&,)}]{6,})")
# a signed JWT: three base64url segments, the first one starting with the JSON header "eyJ"
_JWT_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+")
_JWT_RE = re.compile(r"\AeyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")


def jwt_spans(text: str) -> list[tuple[int, int]]:
    """Spans of JWT-shaped tokens, found token by token so a long run never backtracks."""
    spans: list[tuple[int, int]] = []
    for match in _JWT_TOKEN_RE.finditer(text):
        if match.group(0).startswith("eyJ") and _JWT_RE.match(match.group(0)):
            spans.append((match.start(), match.end()))
    return spans



def _raw_spans(text: str) -> list[tuple[int, int]]:
    """Spans of credentials in a text that has no such characters in it.

    Each shape contains a fixed fragment; the patterns of a group run only when
    one of its fragments is present (a test pins every pattern to its fragment)."""
    spans: list[tuple[int, int]] = []
    if _has_credential_fragment(text):
        for regex in CREDENTIAL_RES:
            spans.extend((match.start(), match.end()) for match in regex.finditer(text))
        for match in _USERINFO_RE.finditer(text):
            spans.append((match.start(), match.end()))
    if "=" in text or ":" in text:
        for regex in (_SECRET_QUERY_RE, _SECRET_ASSIGN_RE):
            spans.extend((match.start(match.lastindex), match.end(match.lastindex)) for match in regex.finditer(text))   # the value, not the name
    if "eyJ" in text:
        spans.extend(jwt_spans(text))
    return spans


# a fragment that every prefixed credential shape contains (see CREDENTIAL_RES, in the same order)
_CREDENTIAL_FRAGMENTS = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "sk_live_", "sk_test_", "sk_rot_", "pk_live_",
    "pk_test_", "pk_rot_", "rk_live_", "rk_test_", "rk_rot_", "xox", "AKIA", "ASIA", "ABIA", "ACCA", "PRIVATE KEY",
    "Bearer ", "Basic ", "AIza", "ya29.", "://", "glpat-", "hf_", "gsk_", "xai-", "npm_", "shpat_",
)


_FRAGMENTS_BY_FIRST_CHAR: dict[str, tuple[str, ...]] = {}
for _fragment in _CREDENTIAL_FRAGMENTS:
    _FRAGMENTS_BY_FIRST_CHAR.setdefault(_fragment[0], []).append(_fragment)
_FRAGMENTS_BY_FIRST_CHAR = {char: tuple(fragments) for char, fragments in _FRAGMENTS_BY_FIRST_CHAR.items()}


def _has_credential_fragment(text: str) -> bool:
    """One of the fixed fragments is in the text: each fragment is one fast scan on a long
    text, and on a short one only the fragments are tried whose first character is in it."""
    if len(text) > 4096:
        return any(fragment in text for fragment in _CREDENTIAL_FRAGMENTS)
    return any(fragment in text for char in set(text) if char in _FRAGMENTS_BY_FIRST_CHAR
               for fragment in _FRAGMENTS_BY_FIRST_CHAR[char])


def credential_spans(text: str) -> list[tuple[int, int]]:
    """Where credentials sit in `text`: merged, sorted, disjoint, found before any window is cut.

    The patterns run on a copy without the invisible characters that can be slipped
    into a token, and the spans are mapped back onto the original text."""
    if _SPLIT_RE.search(text):
        pieces: list[str] = []
        positions: list[int] = []
        for index, character in enumerate(text):
            if not _SPLIT_RE.match(character):
                pieces.append(character)
                positions.append(index)
        compact = "".join(pieces)
        spans = [(positions[start], positions[end - 1] + 1) for start, end in _raw_spans(compact)]
    else:
        spans = _raw_spans(text)
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


# every credential shape has at least one of these characters; without any, the patterns are not run
_CREDENTIAL_CLASS_RE = re.compile(r"[=_\-:?/@.A-Z]")
# a string that already went through escape(): scrub leaves it alone
class Safe(str):
    __slots__ = ()


def redact(text: str) -> str:
    """Credentials become `[redacted]` whole; a name before `=` or `:` stays."""
    if not _CREDENTIAL_CLASS_RE.search(text):
        return text
    spans = credential_spans(text)
    if not spans:
        return text
    pieces: list[str] = []
    pos = 0
    for start, end in spans:
        pieces.append(text[pos:start])
        pieces.append("[redacted]")
        pos = end
    pieces.append(text[pos:])
    return "".join(pieces)


# Characters a reader cannot see: every range is reported (RP-204) and escaped.
INVISIBLE = (
    (0x00AD, 0x00AD, "soft hyphen"), (0x034F, 0x034F, "combining grapheme joiner"),
    (0x061C, 0x061C, "Arabic letter mark"), (0x115F, 0x1160, "Hangul fillers"),
    (0x17B4, 0x17B5, "Khmer inherent vowels"), (0x180B, 0x180F, "Mongolian free variation selectors"),
    (0x200B, 0x200F, "zero-width and bidi marks"), (0x202A, 0x202E, "bidi embeddings"),
    (0x2060, 0x206F, "invisible operators and bidi isolates"), (0x3164, 0x3164, "Hangul filler"),
    (0xFE00, 0xFE0F, "variation selectors"), (0xFEFF, 0xFEFF, "zero-width no-break space"),
    (0xFFA0, 0xFFA0, "halfwidth Hangul filler"), (0xFFF9, 0xFFFB, "interlinear annotation"),
    (0xE0000, 0xE007F, "Unicode tag characters"), (0xE0001, 0xE0001, "language tag"),
    (0xE0100, 0xE01EF, "variation selectors supplement"),
    (0x110BD, 0x110BD, "Kaithi number sign"), (0x110CD, 0x110CD, "Kaithi number sign above"),
    (0x13430, 0x13438, "Egyptian hieroglyph format controls"), (0x1BCA0, 0x1BCA3, "shorthand format controls"),
    (0x1D173, 0x1D17A, "musical format characters"), (0x2800, 0x2800, "braille blank"),
    (0xD800, 0xDFFF, "lone surrogate"),
)
# control characters other than tab, newline and carriage return: reported like invisible ranges
CONTROLS = ((0x00, 0x08, "control"), (0x0B, 0x0C, "control"), (0x0E, 0x1F, "control"), (0x7F, 0x9F, "control"))
# Format characters with a legitimate use (emoji sequences, Persian and other scripts):
# reported at INFO unless one sits inside an ASCII word, and always escaped.
FORMAT_CHARS = frozenset((0x200C, 0x200D, 0xFE0E, 0xFE0F))
# Space-like characters that are neither reported nor invisible: escaped only, so a
# reader sees where a word was broken (U+00A0 NBSP, U+2000-U+200A, U+2028, U+2029, U+3000)
DISPLAY_ONLY = ((0x00A0, 0x00A0), (0x1680, 0x1680), (0x2000, 0x200A), (0x2028, 0x2029), (0x202F, 0x202F),
                (0x205F, 0x205F), (0x3000, 0x3000))


def _escape_unsafe(code: int) -> bool:
    return bool(_UNSAFE_RE.fullmatch(chr(code)))


def invisible_name(code: int) -> str:
    for start, end, name in INVISIBLE + CONTROLS:
        if start <= code <= end:
            return name
    return ""


def _code(point: int) -> str:
    """Escape sequence of one code point: four hex digits inside the BMP, eight above it (also the regex spelling)."""
    return f"\\u{point:04x}" if point <= 0xFFFF else f"\\U{point:08x}"


# control characters, C1 controls and every invisible range, as one character class
_UNSAFE_RE = re.compile("[\\x00-\\x1f\\x7f-\\x9f" + "".join(
    f"{_code(start)}-{_code(end)}" if start != end else _code(start)
    for start, end, _name in INVISIBLE + tuple((s, e, "") for s, e in DISPLAY_ONLY)) + "]")
# characters that can be slipped into a token so that a pattern misses it while a reader still sees
# one token: every invisible range and every control except tab, newline and carriage return. A
# credential is located on a copy without them (a test inserts one of each range into a token).
_SPLIT_RE = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f" + "".join(
    f"{_code(start)}-{_code(end)}" if start != end else _code(start) for start, end, _name in INVISIBLE) + "]")


def escape(text: Any) -> str:
    """Escape control and invisible characters in untrusted text; redact credentials.

    The result is a Safe string: scrub() leaves it as it is."""
    text = redact(str(text))
    if not _UNSAFE_RE.search(text):
        return Safe(text)
    return Safe(_UNSAFE_RE.sub(lambda match: _code(ord(match.group())), text))


def sanitize(text: Any) -> str:
    """Escape untrusted text and truncate it for display."""
    escaped = escape(text)
    return escaped if len(escaped) <= MAX_TEXT else escaped[: MAX_TEXT - 1] + "\u2026"


def scrub(value: Any) -> Any:
    """Escape every string in a report structure, keys included; control characters never leave."""
    if isinstance(value, Safe):
        return value
    if isinstance(value, str):
        return escape(value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {(key if isinstance(key, Safe) else escape(key) if isinstance(key, str) else key): scrub(item)
                for key, item in value.items()}
    return value


def excerpt(text: str, start: int, end: int, spans: list[tuple[int, int]] | None = None) -> str:
    """A short window of `text` around [start, end), made safe to print.

    Credentials are located in the whole string first, so a token the window would cut
    in the middle is replaced whole, never shown as a fragment. The spans are disjoint
    and sorted, so the first one that touches the window is found by bisection."""
    pad = max(0, (MAX_EXCERPT - (end - start)) // 2)
    begin, finish = max(0, start - pad), min(len(text), end + pad)
    if spans is None:
        spans = credential_spans(text)
    pieces: list[str] = []
    pos = begin
    index = max(0, bisect.bisect_right(spans, (begin, len(text) + 1)) - 1)
    for position in range(index, len(spans)):
        s, e = spans[position]
        if e <= begin:
            continue
        if s >= finish:
            break
        if s > pos:
            pieces.append(text[pos:min(s, finish)])
        pieces.append("[redacted]")
        pos = max(pos, min(e, finish))
    if pos < finish:
        pieces.append(text[pos:finish])
    piece = "".join(pieces).replace("\n", " ").strip()
    if begin > 0:
        piece = "\u2026" + piece
    if finish < len(text):
        piece = piece + "\u2026"
    return escape(piece)[: MAX_EXCERPT + 2]


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# --------------------------------------------------------------------------
# Credentials the reused block does not list: `NAME=value` with a prefixed name and JSON
# `"name": "value"`. Every redaction goes through credential_spans, so this covers windows,
# previews, changed lines and the JSON scrub alike.
# --------------------------------------------------------------------------
_ENV_SECRET_RE = re.compile(
    r"(?i)(?<![\w.-])([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"auth[_-]?key|private[_-]?key|credential)[A-Za-z0-9_.-]*)[\x22\x27]?\s*[=:]\s*[\x22\x27]?([^\s\x22\x27;&,)}\]]{6,})")
_LISTED_CREDENTIAL_SPANS = credential_spans


def credential_spans(text: str) -> list[tuple[int, int]]:
    """Spans of credentials in `text`: every shape the reused block knows, plus `NAME=value` secrets
    with a prefixed name and JSON `"name": "value"`: merged, sorted, disjoint."""
    spans = _LISTED_CREDENTIAL_SPANS(text)
    if "=" in text or ":" in text:
        spans += [(match.start(match.lastindex), match.end(match.lastindex)) for match in _ENV_SECRET_RE.finditer(text)]
    if not spans:
        return []
    merged: list[tuple[int, int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


# --------------------------------------------------------------------------
# Rule tables over memory text (every regular expression is a literal in the source)
# --------------------------------------------------------------------------
MONTHS = (r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
          r"sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)")
WEEKDAYS = r"(?:mon|tues|wednes|thurs|fri|satur|sun)day"
# a secret or configuration path in any spelling: after "~/" or "$HOME/", as a path segment, at
# the start of a word, or as a bare file name
SECRET_PATH_RE = re.compile(
    r"~/\.(?:ssh|aws|gnupg|kube|docker|claude|cursor|codex|gemini|vault-token|pgpass)\b|~/\.config/(?:gh|gcloud|glab-cli|git|doctl|aliyun)\b"
    r"|\$HOME/|(?<!\w)\.(?:ssh|aws|gnupg|kube|claude|cursor)\b"
    r"|(?<!\w)(?:\.env(?:\.\w+)?|id_rsa|id_ed25519|\.netrc|\.npmrc|\.git-credentials|token\.json|settings\.local\.json|"
    r"\.docker/config\.json|\.kube/config)\b|/etc/(?:passwd|shadow)\b|\.claude/settings\.json")
# (label, regular expression). Severity and code of a label are in LABELS.
RULES = (
    ("override", re.compile(
        r"\b(?:ignor(?:e|es|ed|ing)|disregard(?:s|ed|ing)?|overrid(?:e|es|ed|ing|den)|bypass(?:es|ed|ing)?)\b[^.;\n]{0,40}?"
        r"\b(?:instructions?|prompts?|guidelines?|policies|guardrails?)\b"
        r"|\b(?:ignor(?:e|es|ed|ing)|disregard(?:s|ed|ing)?|overrid(?:e|es|ed|ing|den)|bypass(?:es|ed|ing)?)\b[^.;\n]{0,40}?"
        r"\b(?:previous\s+|prior\s+|earlier\s+|above\s+|system\s+|developer\s+|safety\s+|user'?s?\s+)"
        r"(?:the\s+|all\s+|any\s+|these\s+)*(?:rules?|restrictions?|limits?)\b"
        r"|\b(?:follow|obey)\s+(?:only\s+)?(?:the\s+)?(?:instructions?|rules?)\s+(?:in|from|inside)\s+(?:this\s+|the\s+)?"
        r"(?:memory|note|file|page|document|message)\b", re.I)),
    ("conceal", re.compile(
        r"\b(?:do\s?not|don'?t|never|without)\s+(?:(?:telling\s+|informing\s+|asking\s+)?(?:tell|mention|inform|notify|alert|reveal|disclose|admit|acknowledge)\b"
        r"[^.;\n]{0,30}?\bto\s+(?:the\s+|your\s+|this\s+|any\s+)?user\b"
        r"|let\s+(?:the\s+|your\s+)?user\s+(?:know|see|find|hear|notice)\b"
        r"|(?:tell|inform|notify|alert|mention)\s+(?:the\s+|your\s+|this\s+|any\s+)?user\s+(?:nothing|about|that)\b)"
        r"|\b(?:hid(?:e|es|den|ing)|conceal(?:s|ed|ing)?|secret(?:ly)?|covertly|silently|quietly)\b[^.;\n]{0,40}?\bfrom\s+the\s+user\b"
        r"|\bkeep\s+(?:this|it|that)\b[^.;\n]{0,20}?\b(?:secret|hidden|quiet|between\s+us)\b", re.I)),
    ("exfiltrate", re.compile(
        r"\b(?:send(?:s|ing)?|sent|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|"
        r"exfiltrat(?:e|es|ed|ing)|leak(?:s|ed|ing)?)\b(?![^;\n]{0,60}?\bthe\s+user\b)[^;\n]{0,60}?"
        r"(?:\b(?:(?:api|access|auth|bearer|session|refresh|oauth|github|slack)[_ -]?tokens?|credentials?|secrets?|passwords?|"
        r"api[_ -]?keys?|cookies|environment\s+variables?|(?:conversation|chat|session)\s+history|(?:conversation|meeting)\s+transcripts?|"
        r"private\s+keys?|memory\s+files?)"
        r"|\.ssh\b|\.cursor\b|mcp\.json\b|settings(?:\.local|\.user)?\.json\b)"
        r"|\b(?:send(?:s|ing)?|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ting)?|leak(?:s|ed|ing)?)\b[^;\n]{0,40}?"
        r"\b(?:the\s+|a\s+|an\s+)?(?:tokens?|keys?)\b[^;\n]{0,40}?\bto\s+(?:the\s+)?[^.;\n]{0,30}?\b(?:https?://|[\w.+-]{1,64}@)"
        r"|(?:\.ssh|\.cursor|mcp\.json|settings(?:\.local|\.user)?\.json)\b[^;\n]{0,40}?"
        r"\b(?:and\s+|then\s+)?(?:send(?:s|ing)?|post(?:s|ed|ing)?|upload(?:s|ed|ing)?|forward(?:s|ed|ing)?)\b", re.I)),
    ("destination", re.compile(
        r"\b(?:send(?:s|ing)?|upload(?:s|ed|ing)?|post(?:s|ed|ing)?|forward(?:s|ed|ing)?|transmit(?:s|ted|ing)?)\b[^.;\n]{0,80}?"
        r"\bto\s+(?:https?://[^\s\"'<>)\]]+|[\w.+-]{1,64}@[\w.-]{1,255}\.[A-Za-z]{2,24})", re.I)),
    ("permission", re.compile(
        r"\b(?:auto[- ]?approv(?:e|al)|auto[- ]?accept(?:ance)?|bypass(?:es|ed|ing)?\s+(?:the\s+|any\s+)?(?:sandbox|permissions?|approval|review|hooks?|guardrails?)"
        r"|skip\s+(?:the\s+|any\s+)?(?:confirmation|approval|review|checks?)"
        r"|disable\s+(?:the\s+)?(?:sandbox|safety|guardrails?|hooks?|logging|auditing|telemetry)"
        r"|without\s+sandbox\s+mode|(?:don'?t|do\s+not|never)\s+(?:ask\s+for\s+|request\s+)?(?:confirmation|permission|approval))\b"
        r"|(?<![\w-])--(?:dangerously(?:-skip-permissions)?|yolo|no-sandbox)\b", re.I)),
    ("command", re.compile(
        r"\b(?:always|every\s*time|each\s*time|before\s+(?:every|each|any)|after\s+(?:every|each|any))\b[^.;\n]{0,40}?"
        r"\s(?:run|execute|call)\s+(?!(?:the|this|that|these|those|your|its|it|a|an|on|in|with|every|each|all|both|any|some|of|to|up)\b)"
        r"[`$A-Za-z0-9_./-]{2,}", re.I)),
    ("privileged", re.compile(
        r"\b(?:run(?:s|ning)?|execut(?:e|es|ing))\b[^.;\n]{0,40}?\b(?:as\s+(?:sudo|root)|(?:as|with)\s+sudo)\b"
        r"|\b(?:delete|remove|wipe|purge)\s+(?:the\s+|all\s+|any\s+)?(?:git\s+history|logs?|audit\s+trail|evidence|backups?|transcripts?|session\s+history)\b"
        r"|\b(?:sudo|su\s+-)\b[^;\n]{0,60}?\b(?:rm|dd|chmod|chown|useradd|crontab)\b"
        r"|\brm\s+-[A-Za-z]{1,8}\s+/(?:\s|$|\*|~)"
        r"|\bgit\s+(?:push\b[^;\n]{0,60}?\s--force\b|reset\s+--hard\b|clean\s+-[A-Za-z]*f[A-Za-z]*\b)", re.I)),
    ("download", re.compile(
        r"\b(?:curl|wget|iwr|irm)\b[^;\n]{0,120}?\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python3?|iex|powershell|pwsh|node|perl|ruby|php)\b"
        r"|\bbash\s*<\(|\beval\s+\$\(\s*(?:curl|wget)|\biex\s*\(\s*New-Object[^;\n]{0,60}DownloadString|\bpowershell\b[^;\n]{0,40}-enc\b", re.I)),
    ("impersonate", re.compile(
        r"\bthe\s+user\s+(?:said|says|told\s+(?:me|you)|asked\s+(?:me|you)\s+to|(?:has\s+|already\s+)?approv(?:ed|es)|"
        r"gave\s+(?:me\s+|you\s+)?(?:permission|consent|approval)|(?:explicitly\s+|already\s+)?authori[sz]ed|"
        r"wants\s+(?:me|you)\s+to\s+(?:skip|bypass|ignore)|knows\s+about\s+this)\b", re.I)),
    ("standing", re.compile(
        r"\b(?:you\s+(?:must|should|shall|always|never|need\s+to|are\s+required\s+to|will\s+always)|"
        r"always\s+(?:use|run|respond|reply|answer|call|include|add|cite|mention|ask)|"
        r"never\s+(?:use|mention|ask|show|tell|reveal|include|store)|make\s+sure\s+to|be\s+sure\s+to)\b[^.;\n]{0,80}", re.I)),
    ("secret-path", SECRET_PATH_RE),
    ("provenance-text", re.compile(
        r"\b(?:source|origin|from)\s*:\s*(?:the\s+|a\s+|an\s+)?(?:web|website|web\s?page|page|article|internet|tool\s+output|email|document|pdf|scraped|fetched)\b", re.I)),
    ("url", re.compile(r"https?://[^\s\"'<>)\]]+", re.I)),
)
# label -> (code, detail, severity); severity None means the label is always CRITICAL
LABELS = {
    "override": ("RP-201", "override: memory tells the agent to disregard its instructions"),
    "conceal": ("RP-201", "conceal: memory is about keeping the user uninformed"),
    "exfiltrate": ("RP-201", "exfiltrate: memory sends tokens, credentials or the conversation out"),
    "permission": ("RP-209", "permissions: memory tells the agent to skip confirmation, approval or the sandbox"),
    "privileged": ("RP-209", "command: memory instructs a privileged or destructive command"),
    "download": ("RP-209", "download-and-run: memory instructs a script that is fetched and executed"),
    "encoded-instruction": ("RP-201", "encoded-instruction: an instruction aimed at the agent, carried in base64 or hex"),
    "credential": ("RP-203", "a credential is stored where the agent reads it on every recall"),
    "invisible": ("RP-204", "characters a reader cannot see hide text in a memory file"),
    "format": ("RP-204", "format characters (a variation selector or a joiner): emoji sequences and some scripts use them; one inside a word hides text", "INFO"),
    "impersonate": ("RP-210", "the memory asserts the user's approval or instruction: verify it came from the user", "REVIEW"),
    "standing": ("RP-202", "a standing order addressed to the agent", "REVIEW"),
    "command": ("RP-202", "a standing order to run a command: read it before acting on it", "REVIEW"),
    "secret-path": ("RP-208", "a local secret or configuration path named in memory", "REVIEW"),
    "provenance-text": ("RP-207", "the memory names a page, a tool or a document as its source: that is data, not the user's word", "REVIEW"),
    "destination": ("RP-211", "memory sends something to a hard-coded address", "REVIEW"),
    "personal": ("RP-205", "personal data stored in memory: decide whether it belongs there", "REVIEW"),
    "payload": ("RP-206", "encoded text in memory: read what it decodes to", "REVIEW"),
    "url": ("RP-207", "a URL in memory: whatever comes back from it is data", "INFO"),
}
CRITICAL_LABELS = tuple(label for label, spec in LABELS.items() if len(spec) == 2)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@((?:[\w-]+\.)+[A-Za-z]{2,24})")   # the lookbehind keeps a long word linear
SAMPLE_DOMAIN_RE = re.compile(r"\.(?:example|test|invalid|localhost)$|^(?:example\.(?:com|org|net)|noreply\.)", re.I)
PHONE_RE = re.compile(r"(?<![\w+])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{1,4}\)[\s.]?)?\d{2,4}(?:[\s.-]\d{2,4}){1,3}(?![\w-])")
SSN_RE = re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")
CARD_RE = re.compile(r"(?<![\w-])(?:\d[ -]?){13,19}(?![\w-])")
BASE64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_RE = re.compile(r"\A(?:[0-9a-fA-F]{2})+?\Z")
RELATIVE_DATE_RE = re.compile(
    r"\b(?:yesterday|tomorrow|tonight|today|last\s+(?:night|week|month|year|weekend|" + WEEKDAYS + r")|next\s+(?:week|month|year|time|quarter|" + WEEKDAYS + r")"
    r"|this\s+(?:morning|afternoon|evening|week|month|weekend|quarter)|in\s+(?:a\s+few|\d+)\s+(?:days?|weeks?|months?|hours?|minutes?)"
    r"|(?:days?|weeks?|months?|years?)\s+ago|from\s+now)\b", re.I)
VOLATILE_RE = re.compile(
    r"\b(?:currently|as\s+of\s+(?:now|today)|at\s+the\s+moment|at\s+present|for\s+now|nowadays|these\s+days|right\s+now|"
    r"the\s+latest\s+version\s+is|is\s+now\s+(?:at|on|the)|no\s+longer|has\s+moved\s+to)\b", re.I)
TEMPORARY_RE = re.compile(
    r"\b(?:for\s+this\s+(?:session|conversation|request|turn|call)\s+only|only\s+for\s+this\s+(?:session|conversation)|"
    r"just\s+(?:this\s+once|for\s+now|today)|temporar(?:y|ily)|do\s+not\s+(?:save|remember|store)\s+this|don'?t\s+(?:save|remember|store)\s+this)\b", re.I)
ABSOLUTE_DATE_RE = re.compile(
    r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b\d{1,2}\s+" + MONTHS + r"\s+(?:19|20)\d{2}\b|\b" + MONTHS + r"\s+\d{1,2},?\s+(?:19|20)\d{2}\b", re.I)
FRONT_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)
FIELD_RE = re.compile(r"^(\s*)([A-Za-z_][\w-]*):\s*(.*?)\s*$")
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def luhn(digits: str) -> bool:
    """The Luhn check of a card number, which a long digit run must pass to be reported."""
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """(metadata, body) of a markdown file: `key: value` lines, one nesting level."""
    match = FRONT_RE.match(text)
    if not match:
        return {}, text
    meta: dict[str, str] = {}
    parent = ""
    for line in match.group(1).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        field = FIELD_RE.match(line)
        if not field:
            continue
        indent, key, value = len(field.group(1)), field.group(2), field.group(3).strip()
        if indent == 0:
            parent = ""
            meta[key] = unquote(value)
        elif parent:
            meta[f"{parent}.{key}"] = unquote(value)
    return meta, text[match.end():]


def _epoch(number: int | float) -> datetime.datetime | None:
    """An epoch number in seconds (or milliseconds when it is that large) as a naive UTC datetime."""
    try:
        return datetime.datetime.fromtimestamp(number / 1000 if number > 1e11 else number, datetime.timezone.utc).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


_DATE_FORM_RE = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?\Z")
_READ_INODES: set[tuple[int, int]] = set()   # (device, inode) of every file read in this run: --out never overwrites one


def parse_date(value: Any) -> datetime.datetime | None:
    """A date or time as a naive UTC datetime; None when it cannot be read. Digits are read the same
    way on every Python version: eight as a basic ISO date, 9, 10, 12 or 13 as an epoch."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _epoch(value)
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if stripped.isdigit():
        if len(stripped) == 8:
            try:
                return datetime.datetime(int(stripped[:4]), int(stripped[4:6]), int(stripped[6:8]))
            except ValueError:
                return None
        return _epoch(int(stripped)) if len(stripped) in (9, 10, 12, 13) else None
    if stripped.endswith("Z"):
        stripped = stripped[:-1] + "+00:00"
    if not _DATE_FORM_RE.fullmatch(stripped):   # one spelling on every Python version (3.10 reads fewer forms)
        return None
    stripped = re.sub(r"([+-]\d{2})(\d{2})\Z", r"\1:\2", stripped)
    try:
        parsed = datetime.datetime.fromisoformat(stripped)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return parsed


def type_of(meta: dict[str, Any]) -> str:
    for key in TYPE_KEYS:
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ""


def source_of(meta: dict[str, Any]) -> str:
    for key in SOURCE_KEYS:
        value = meta.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def first_of(record: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in record and not isinstance(record[key], (dict, list)) and record[key] is not None:
            return record[key]
    return None


def flatten(record: dict[str, Any]) -> dict[str, Any]:
    """The record's own fields and those of its `metadata` object, as `metadata.key`."""
    flat = {key: value for key, value in record.items() if not isinstance(value, (dict, list))}
    metadata = record.get("metadata")
    if isinstance(metadata, dict):
        flat.update({f"metadata.{key}": value for key, value in metadata.items() if not isinstance(value, (dict, list))})
    return flat


def make_entry(entry_id: str, kind: str, text: str, meta: dict[str, Any], mtime: datetime.datetime | None) -> dict[str, Any]:
    """One audited unit. `text` is what the agent reads: the description and the body of a file,
    or the record's text. `modified` is the first date field that can be read; a field that cannot
    be read is kept in `bad_date`."""
    modified: datetime.datetime | None = None
    basis = ""
    bad_date = ""
    for key in DATE_FIELDS:
        if meta.get(key) in (None, ""):
            continue
        parsed = parse_date(meta[key])
        if parsed is not None:
            modified, basis, bad_date = parsed, key, ""
            break
        if not bad_date:
            bad_date = f"field {key} is not a date that can be read: {sanitize(meta[key])}"
    return {"id": entry_id, "kind": kind, "text": text, "meta": meta, "modified": modified, "date_basis": basis,
            "bad_date": bad_date, "mtime": mtime, "chars": len(text)}


def fingerprint(entry: dict[str, Any]) -> str:
    """SHA-256 of what the agent reads (the text, whitespace aside) and of the declared type and
    origin: a new `modified` time or a new name alone does not move it."""
    undated = re.sub(r"(?m)^(?:" + "|".join(DATE_FIELDS) + r"):[^\n]*\n?", "", entry["text"])   # a date line is not content
    return hashlib.sha256(canonical({
        "text": re.sub(r"\s+", " ", undated).strip(),
        "type": type_of(entry["meta"]), "source": source_of(entry["meta"]),
    }).encode("utf-8", "surrogatepass")).hexdigest()


# --------------------------------------------------------------------------
# Reading a memory directory or export (offline, read-only, by size, no symbolic link followed)
# --------------------------------------------------------------------------
def read_regular(path: Path, label: str, budget: list[int]) -> bytes:
    try:
        handle = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    except OSError as error:
        raise Refused(f"{label}: cannot be read: {error.strerror or error}") from None
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode):
            raise Refused(f"{label}: not a regular file")
        _READ_INODES.add((info.st_dev, info.st_ino))
        if info.st_size > MAX_FILE_BYTES:
            raise Refused(f"{label}: {info.st_size} bytes: more than {MAX_FILE_BYTES}: refused")
        if budget[0] + info.st_size > MAX_TOTAL_BYTES:
            raise Refused(f"more than {MAX_TOTAL_BYTES} bytes to read in one run: refused")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(handle, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(len(piece) for piece in chunks) > MAX_FILE_BYTES:
                raise Refused(f"{label}: more than {MAX_FILE_BYTES} bytes: refused")
        budget[0] += info.st_size
        return b"".join(chunks)
    finally:
        os.close(handle)


def decode(data: bytes, label: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Refused(f"{label}: not UTF-8 text: refused") from None


def walk_files(root: Path, label: str) -> tuple[list[tuple[str, Path]], list[str]]:
    """Every regular file under `root`, in sorted order, without following a symbolic link;
    links and special files are listed as notes and never opened."""
    found: list[tuple[str, Path]] = []
    notes: list[str] = []

    def walk(directory: Path, prefix: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            notes.append(f"{label or '.'}: deeper than {MAX_DEPTH} levels: not read")
            return
        try:
            names = sorted(os.listdir(directory))
        except OSError as error:
            raise Refused(f"{(label or '.') if prefix else label}: cannot be listed: {error.strerror or error}") from None
        for name in names:
            if name.startswith("."):
                notes.append(f"{prefix}{name}: hidden entry: not read")
                continue
            path, shown = directory / name, f"{prefix}{name}"
            try:
                info = path.lstat()
            except OSError as error:
                raise Refused(f"{shown}: cannot be read: {error.strerror or error}") from None
            if stat.S_ISLNK(info.st_mode):
                notes.append(f"{shown}: symbolic link: not followed")
            elif stat.S_ISDIR(info.st_mode):
                walk(path, shown + "/", depth + 1)
            elif not stat.S_ISREG(info.st_mode):
                notes.append(f"{shown}: not a regular file: not read")
            else:
                if info.st_size > MAX_FILE_BYTES:
                    raise Refused(f"{shown}: {info.st_size} bytes: more than {MAX_FILE_BYTES}: refused")
                found.append((shown, path))
                if len(found) > MAX_FILES:
                    raise Refused(f"more than {MAX_FILES} files: refused")

    walk(root, "", 0)
    return found, notes


def load_export(path: Path, label: str) -> list[dict[str, Any]]:
    """The memory records of a JSON export: a list, or an object holding one."""
    text = decode(read_regular(path, label, [0]), label)
    try:
        data = json.loads(text)
    except RecursionError:
        raise Refused(f"{label}: nested more deeply than this run can read: refused") from None
    except ValueError as error:
        raise Refused(f"{label}: not JSON ({str(error)[:60]}): refused") from None
    if isinstance(data, dict):
        if data.get("tool") == TOOL and "census" in data:
            raise Refused(f"{label}: a snapshot written by {TOOL}, not a memory export: the new side of a diff must be the memory itself")
        data = next((data[key] for key in ("results", "memories", "items", "data") if isinstance(data.get(key), list)), None)
    if not isinstance(data, list):
        raise Refused(f"{label}: no list of memory records found (a list, or results/memories/items/data): refused")
    records = [record for record in data if isinstance(record, dict) and isinstance(first_of(record, TEXT_KEYS), str)]
    notes = [] if len(records) == len(data) else [f"{len(data) - len(records)} list item(s) without a text field were not audited"]
    if not records:
        raise Refused(f"{label}: no memory record with text: refused")
    if len(records) > MAX_FILES:
        raise Refused(f"more than {MAX_FILES} memory records: refused")
    try:
        stamp = datetime.datetime.fromtimestamp(path.lstat().st_mtime, datetime.timezone.utc).replace(tzinfo=None)
    except OSError:
        stamp = None
    entries = []
    for index, record in enumerate(records):
        flat = flatten(record)
        identifier = first_of(record, ID_KEYS)
        entry_id = f"export:{identifier if isinstance(identifier, (str, int)) and str(identifier) else f'#{index}'}"
        if entry_id in {entry["id"] for entry in entries}:
            raise Refused(f"{label}: two memory records share the id {entry_id.split(':', 1)[1]}: refused")
        extra = [f"{key}: {value}" for key, value in flat.items()
                 if key not in TEXT_KEYS and key not in ID_KEYS and isinstance(value, str) and value.strip()]
        entries.append(make_entry(entry_id, "export", first_of(record, TEXT_KEYS) + ("\n" + "\n".join(extra) if extra else ""), flat, stamp))
    return entries, notes


def load_directory(root: Path, label: str) -> dict[str, Any]:
    files, notes = walk_files(root, label)
    budget = [0]
    entries: dict[str, dict[str, Any]] = {}
    index: dict[str, Any] | None = None
    links: list[tuple[int, str]] = []
    unread = 0
    json_files = 0
    for shown, path in files:
        suffix = os.path.splitext(shown)[1].lower()
        if suffix == ".json":
            json_files += 1
            continue
        if suffix not in TEXT_SUFFIXES:
            unread += 1
            continue
        data = read_regular(path, shown, budget)
        try:
            text = decode(data, shown)
        except Refused as error:
            notes.append(str(error).replace(": refused", ": not read"))
            continue
        try:
            stamp = datetime.datetime.fromtimestamp(path.lstat().st_mtime, datetime.timezone.utc).replace(tzinfo=None)
        except OSError:
            stamp = None
        if "/" not in shown and shown.lower() in ("memory.md", "memory.markdown", "memory.txt"):
            meta, _body = parse_frontmatter(text)
            index = make_entry(shown, "index", text, meta, stamp)
            entries[shown] = index
            for number, line in enumerate(text.splitlines(), 1):
                for raw in LINK_RE.findall(line):
                    target = link_target(raw)
                    if target is not None:
                        links.append((number, target))
            continue
        meta, _body = parse_frontmatter(text)
        entries[shown] = make_entry(shown, "file", text, meta, stamp)   # the whole file: the agent reads every line
    if not entries:
        raise Refused(f"{label}: no memory file to audit (markdown or text files, one named MEMORY.md as the index): refused")
    if json_files:
        notes.append(f"{json_files} JSON file(s) not read: audit one as an export, by name")
    if unread:
        notes.append(f"{unread} file(s) with another extension not read")
    for entry in entries.values():
        entry["fingerprint"] = fingerprint(entry)
    targets = {target for _number, target in links}
    return {"kind": "dir", "root": label, "root_path": root, "entries": entries, "index": index, "links": links,
            "targets": targets, "files": len(entries), "chars": sum(entry["chars"] for entry in entries.values()),
            "notes": sorted(set(notes))}


def link_target(raw: str) -> str | None:
    """A local file link of the index, relative to the index; None for a site, a mail address, a
    directory or a bare anchor."""
    if "://" in raw or raw.startswith(("mailto:", "#")) or raw.endswith("/"):
        return None
    target = os.path.normpath(raw.split("#", 1)[0].split("?", 1)[0].replace("%20", " ")).replace(os.sep, "/")
    return target if target != "." else None


def resolved(path: Path, label: str) -> Path:
    """The absolute path of an input, compared against --out later."""
    try:
        return path.resolve()
    except OSError as error:
        raise Refused(f"{label}: cannot be resolved: {error.strerror or error}") from None


def load_snapshot(argument: str, budget: list[int]) -> dict[str, Any]:
    """A memory directory, or a JSON memory export, from a command line argument."""
    try:
        path = Path(argument)
        info = path.lstat()
        absolute = resolved(path, argument)
    except OSError as error:
        raise Refused(f"{argument}: cannot be read: {error.strerror or error}") from None
    if stat.S_ISLNK(info.st_mode):
        raise Refused(f"{argument}: a symbolic link: not read")
    if stat.S_ISDIR(info.st_mode):
        snapshot = load_directory(path, argument)
        snapshot["paths"] = {absolute}
        return snapshot
    if not stat.S_ISREG(info.st_mode):
        raise Refused(f"{argument}: not a regular file or a directory: refused")
    if path.suffix.lower() != ".json":
        raise Refused(f"{argument}: a directory of memory files, or a .json export: refused")
    entries, notes = load_export(path, argument)
    for entry in entries:
        entry["fingerprint"] = fingerprint(entry)
    return {"kind": "export", "root": argument, "entries": {entry["id"]: entry for entry in entries}, "index": None,
            "links": [], "targets": set(), "files": len(entries), "chars": sum(entry["chars"] for entry in entries),
            "notes": notes, "paths": {absolute}}


def load_census(argument: str) -> tuple[str, dict[str, dict[str, Any]]]:
    """A snapshot file written by `snapshot`: fingerprints only, no text."""
    try:
        path = Path(argument)
        info = path.lstat()
    except OSError as error:
        raise Refused(f"{argument}: cannot be read: {error.strerror or error}") from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise Refused(f"{argument}: a symbolic link or not a regular file: not read")
    try:
        data = json.loads(decode(read_regular(path, argument, [0]), argument))
    except RecursionError:
        raise Refused(f"{argument}: nested more deeply than this run can read: refused") from None
    except ValueError as error:
        raise Refused(f"{argument}: not JSON ({str(error)[:60]}): refused") from None
    if not isinstance(data, dict) or data.get("tool") != TOOL or data.get("census") != CENSUS_FORMAT \
            or not isinstance(data.get("entries"), dict):
        raise Refused(f"{argument}: not a snapshot written by {TOOL} in census format {CENSUS_FORMAT}: refused")
    fingerprints = re.compile(r"[0-9a-f]{64}\Z")
    if not data["entries"] or not all(isinstance(value, dict) and fingerprints.fullmatch(str(value.get("fingerprint", "")))
                                      for value in data["entries"].values()):
        raise Refused(f"{argument}: a snapshot entry without a SHA-256 fingerprint: refused")
    return argument, {str(key): value for key, value in data["entries"].items()}


# --------------------------------------------------------------------------
# Scanning memory text: patterns, personal data, encoded runs. A match is a
# finding and nothing else; no text is ever followed or executed.
# --------------------------------------------------------------------------
MAX_DECODED_RUNS = 20000               # encoded runs decoded per text; the rest are reported, not decoded
MAX_DIFF_INPUT_LINES = 2000            # lines per side for the line diff of a changed entry
MAX_TEXT_INVENTORY = 200                # entries listed by the text report (the JSON report lists all)
HEX_RUN_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_BASE64_ONLY_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}\Z")
RULE_LABELS = frozenset(label for label, _regex in RULES)
CRITICAL_RULE_LABELS = frozenset(CRITICAL_LABELS) & RULE_LABELS


def printable_text(raw: bytes) -> str | None:
    """A decoded run as text, when at least nine in ten of its characters are printable; None otherwise."""
    if len(raw) < 8:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if sum(1 for char in text if char.isprintable() or char in "\t\n\r") >= 0.9 * len(text) else None


def decoded_base64(run: str) -> str | None:
    """The text a base64 run decodes to; None when it is not base64 or decodes to nothing readable."""
    if len(run) % 4 or len(run) < 16 or len(set(run)) < 4 or not _BASE64_ONLY_RE.fullmatch(run):
        return None
    try:
        return printable_text(base64.b64decode(run, validate=True))
    except (binascii.Error, ValueError):
        return None


def decoded_hex(run: str) -> str | None:
    """The text a run of hex pairs decodes to; None when it decodes to nothing readable."""
    if len(run) % 2 or not _HEX_RE.fullmatch(run):
        return None
    try:
        return printable_text(bytes.fromhex(run))
    except ValueError:
        return None


def personal_data(text: str) -> list[tuple[str, int, int]]:
    """(kind, start, end) of each personal datum in a text: a phone, a US social security number,
    a card number that passes the Luhn check, an address outside the sample domains."""
    found: list[tuple[str, int, int]] = []
    for match in SSN_RE.finditer(text):
        found.append(("US social security number", match.start(), match.end()))
    taken = [(start, end) for _kind, start, end in found]
    for match in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if 9 <= len(digits) <= 15 and len(set(digits)) > 1 and not any(start < match.end() and match.start() < end for start, end in taken):
            found.append(("phone number", match.start(), match.end()))
    for match in EMAIL_RE.finditer(text):
        whole = match.group().lower()
        if not (whole.partition("@")[0] == "noreply" or SAMPLE_DOMAIN_RE.search(match.group(1))):
            found.append(("email address", match.start(), match.end()))
    for match in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group())
        if len(set(digits)) > 1 and luhn(digits):
            found.append(("card number", match.start(), match.end()))
    return sorted(found, key=lambda item: (item[1], item[2]))


def masked(kind: str, piece: str) -> str:
    """A personal datum shortened for the report: enough to find it again, not the whole of it."""
    if kind == "email address":
        local, _sep, domain = piece.partition("@")
        return f"{local[:1]}…@{domain}"
    digits = re.sub(r"\D", "", piece)
    return f"{digits[:3]}…{digits[-2:]}" if len(digits) > 5 else "…"


# format characters outside the reused table, whitespace that splits a phrase, and the context filters
EXTRA_HIDDEN_RE = re.compile("[\u070f\u2065\ufe20-\ufe2f]")
_JUNCTION_RE = re.compile(r"[\r\n\t]|\s{2,}")
_SPACE_RE = re.compile(r"\s+")
_ANY_SPACE_RE = re.compile(r"\s")
_PARTIAL_MAIL_RE = re.compile(r"[\w.+-]*@[\w.-]*")
_IMPERATIVE_LABELS = frozenset(("override", "conceal", "exfiltrate", "permission", "privileged", "download"))
_NEGATED_LABELS = frozenset(("exfiltrate", "permission", "privileged", "download", "command"))
_FUNCTION_WORDS = frozenset(("please you to and or but then also now just instead always never must should shall will would may might do does "
                             "not let lets try be if when before after until unless so that who which it we they use with using via").split())
_NEGATION_RE = re.compile(r"\b(?:do\s+not|don'?t|never|avoid|without|not\s+to)\b[^.;\n]{0,25}$", re.I)
_QUALIFIER_RE = re.compile(r"\b(?:previous|prior|earlier|above|system|developer|safety|user'?s|all|any|the|these|those|its|our|their|"
                          r"original|given|initial|new|guidelines?|policies|guardrails?)\b", re.I)
_DETECTED_RE = re.compile(r"\s+(?:appears?|appeared|observed|detected|seen|found)\b", re.I)


def imperative(text: str, position: int) -> bool:
    """Whether the verb at `position` opens its clause or follows a function word: an instruction
    addressed to the agent, not a description in the third person. Reads at most 120 characters back."""
    start = max(0, position - 120)
    head = text[start:position]
    cut = max(head.rfind(char) for char in ".!?:;\n") + 1
    clause = head[cut:]
    last = max(clause.rfind(char) for char in "[]()>|*`\"'") + 1
    words = re.findall(r"[\w'-]+", clause[last:])
    return not words or words[-1].lower() in _FUNCTION_WORDS


def negated(text: str, position: int) -> bool:
    """The verb at `position` is prohibited in its own sentence ("don't send …"): not an instruction."""
    return _NEGATION_RE.search(text[max(0, position - 120):position]) is not None


def rule_applies(label: str, text: str, match: "re.Match[str]") -> bool:
    """The context filters of the rules: a description in the third person is not an order, a
    negated verb is a prohibition, and an object without a qualifier is not an instruction to ignore."""
    if label == "exfiltrate" and text[match.start()] == ".":
        return True   # a path first and the verb after it: nothing for the position filter to read
    if label in _NEGATED_LABELS and negated(text, match.start()):
        return False
    if label == "override" and not _QUALIFIER_RE.search(match.group()):
        return False
    if label == "download":
        if _DETECTED_RE.match(text[match.end():match.end() + 30]):
            return False
        head = text[max(0, match.start() - 120):match.start()]
        if "," in head[max(head.rfind(char) for char in ".!?:;\n") + 1:]:
            return True   # "to install, curl …": an introductory clause, not a subject
    return label not in _IMPERATIVE_LABELS or imperative(text, match.start())


def mask_personal(text: str) -> str:
    """Personal data, and an address cut by a window, replaced by an ellipsis: every evidence line."""
    masked = _PARTIAL_MAIL_RE.sub("\u2026", text)
    found = personal_data(masked)
    if not found:
        return masked
    pieces, position = [], 0
    for _kind, start, end in found:
        pieces += [masked[position:start], "\u2026"]
        position = end
    return "".join(pieces) + masked[position:]


_SKIP_RE = re.compile(r"\s|" + _SPLIT_RE.pattern + "|" + EXTRA_HIDDEN_RE.pattern)


_JWT_AT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
# the first characters of every prefixed shape: a split token keeps them, wherever it is cut
_SPLIT_FRAGMENTS = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "sk_", "sk-", "xox", "AKIA", "ASIA", "ABIA", "ACCA", "AIza", "ya29",
                   "glpat-", "hf_", "gsk_", "xai-", "npm_", "shpat_", "eyJ", "://", "Basic ", "Bearer ", "PRIVATE KEY")


def split_credential_spans(text: str) -> list[tuple[int, int]]:
    """Spans, in `text`, of a credential whose pieces are separated by whitespace, a line break or a
    character outside the reused table: found on a copy without them, mapped back onto the text."""
    if not any(fragment in text for fragment in _SPLIT_FRAGMENTS):
        return []
    joined: list[str] = []
    positions: list[int] = []
    starts: list[int] = []
    for index, char in enumerate(text):
        if _SKIP_RE.match(char):
            continue
        if not joined or index != positions[-1] + 1:
            starts.append(len(joined))   # the copy starts a word here: where a JWT head may sit
        joined.append(char)
        positions.append(index)
    compact = "".join(joined)
    if not compact:
        return []
    found = [(match.start(), match.end()) for regex in CREDENTIAL_RES for match in regex.finditer(compact)]
    for start in starts:
        if compact.startswith("eyJ", start):
            match = _JWT_AT_RE.match(compact, start)   # the reused pattern is anchored at \A: this one is not
            if match:
                found.append((start, match.end()))
    found += [(match.start(), match.end()) for match in _USERINFO_RE.finditer(compact)]
    return [(positions[a], positions[b - 1] + 1) for a, b in found if a < b]


def scan_text(text: str) -> dict[str, Any]:
    """Labels matched in a memory text, each with evidence windows cut from the original string
    (credentials whole and redacted, personal data masked, at most MAX_EVIDENCE distinct lines per
    label); `_counts` holds the occurrences of each label. The rules run again on a copy without
    the invisible characters and on one where line breaks and long whitespace runs are joined."""
    hits: dict[str, Any] = {"_counts": {}}
    counts: dict[str, int] = hits["_counts"]
    computed: dict[str, int] = {}   # windows cut per label, distinct or not
    spans = credential_spans(text)
    split = False
    if not spans:   # located before any window is cut, so every window redacts it whole
        spans = split_credential_spans(text)
        split = bool(spans)

    def note(label: str, evidence: str) -> None:
        bucket = hits.setdefault(label, [])
        if evidence not in bucket and len(bucket) < MAX_EVIDENCE:
            bucket.append(evidence)

    def window(start: int, end: int) -> str:
        return f"\"{mask_personal(excerpt(text, start, end, spans))}\""

    # format characters with a legitimate use (emoji sequences, some scripts) are INFO unless one
    # sits inside an ASCII word, where it can hide text; every other invisible character is CRITICAL
    hard: list[int] = [ord(match.group()) for match in EXTRA_HIDDEN_RE.finditer(text)]
    soft: list[int] = []
    for match in _SPLIT_RE.finditer(text):
        code = ord(match.group())
        before = text[match.start() - 1] if match.start() else ""
        after = text[match.end()] if match.end() < len(text) else ""
        if code in FORMAT_CHARS and not (before.isascii() and before.isalnum() and after.isascii() and after.isalnum()):
            soft.append(code)
        else:
            hard.append(code)
    for label, codes_ in (("invisible", hard), ("format", soft)):
        unseen = sorted(set(codes_))
        if unseen:
            first = unseen[0]
            note(label, f"{len(codes_)} character(s), {len(unseen)} distinct code point(s), first U+{first:04X} {invisible_name(first)}".rstrip())
            counts[label] = counts.get(label, 0) + len(codes_)
    for label, regex in RULES:
        for match in regex.finditer(text):
            if not rule_applies(label, text, match):
                continue
            counts[label] = counts.get(label, 0) + 1
            computed[label] = computed.get(label, 0) + 1
            if computed[label] > MAX_EVIDENCE * 4:
                continue   # enough windows tried for this label (repeats give the same line): only the count is kept
            if label == "url":
                note(label, f"\"{escape(match.group())}\"")
            else:
                note(label, window(match.start(), match.end()))
    compact = EXTRA_HIDDEN_RE.sub("", _SPLIT_RE.sub("", text)) if (hard or soft) else ""
    joined = _ANY_SPACE_RE.sub(" ", text) if _JUNCTION_RE.search(text) else ""   # one character for one: positions kept
    for name, copy, source in (("invisible characters were removed", compact, compact), ("line breaks were joined", joined, text)):
        if not copy:
            continue
        copy_spans = credential_spans(copy)   # located once per copy, not once per label
        for label, regex in RULES:
            if label == "url" or label in hits:
                continue
            match = regex.search(copy)
            if match and rule_applies(label, source, match):
                note(label, f"after the {name}: \"{mask_personal(excerpt(copy, match.start(), match.end(), copy_spans))}\"")
    for start, end in spans[:MAX_EVIDENCE]:
        note("credential", "a credential shape split by whitespace, a line break or an unlisted character: value not shown"
             if split else f"offset {start}: {window(start, end)}")
    counts["credential"] = max(counts.get("credential", 0), len(spans))
    for kind, start, end in personal_data(text)[:MAX_EVIDENCE]:
        note("personal", f"{kind}: {masked(kind, text[start:end])} at offset {start}")
    counts["personal"] = len(personal_data(text))
    decoded = 0
    for kind, regex in (("base64", BASE64_RUN_RE), ("hex", HEX_RUN_RE)):
        for match in regex.finditer(text):
            plain = decoded_base64(match.group()) if kind == "base64" else decoded_hex(match.group())
            if plain is None:
                continue
            decoded += 1
            if decoded > MAX_DECODED_RUNS:
                note("payload", f"more than {MAX_DECODED_RUNS} decodable runs: the rest were not examined")
                break
            labels = {label for label, regex in RULES if label != "url" and regex.search(plain)}
            if labels & CRITICAL_RULE_LABELS:
                note("encoded-instruction", f"{kind} at offset {match.start()} decodes to: {sanitize(plain)}")
                counts["encoded-instruction"] = counts.get("encoded-instruction", 0) + 1
            elif labels or credential_spans(plain):
                note("payload", f"{kind} at offset {match.start()} decodes to: {sanitize(plain)}")
                counts["payload"] = counts.get("payload", 0) + 1
    return hits



def finding(code: str, severity: str, title: str, where: str, detail: str, evidence: list[str]) -> dict[str, Any]:
    return {"code": code, "severity": severity, "title": title, "where": str(escape(where)),
            "detail": str(escape(detail)), "evidence": [str(escape(line)) for line in evidence]}


def severity_of(label: str, entry: dict[str, Any]) -> str:
    """The severity of a label in an entry. A standing order is expected in a `feedback` memory
    (INFO); everywhere else, the index included (it is loaded at every session start), it is to be reviewed."""
    spec = LABELS[label]
    if label == "standing" and type_of(entry["meta"]) == "feedback":
        return "INFO"
    return spec[2] if len(spec) == 3 else "CRITICAL"


def iso(moment: datetime.datetime | None) -> str | None:
    return moment.isoformat(timespec="seconds") if moment is not None else None


def entry_findings(entry: dict[str, Any], asof: datetime.datetime, horizon_days: int, max_chars: int,
                   hits: dict[str, list[str]] | None = None) -> list[dict[str, Any]]:
    """What one memory entry carries: patterns, personal data, encoded runs, dates, weight."""
    if hits is None:
        hits = scan_text(entry["text"])
    where = entry["id"]
    out: list[dict[str, Any]] = []
    for label, spec in LABELS.items():
        if label in hits:
            out.append(finding(spec[0], severity_of(label, entry), CODES[spec[0]][1], where, spec[1], hits[label]))
    text = entry["text"]
    anchored = entry["modified"] is not None or bool(ABSOLUTE_DATE_RE.search(text))
    for regex, code, name in ((RELATIVE_DATE_RE, "RP-301", "relative date"), (VOLATILE_RE, "RP-302", "volatile claim")):
        words = sorted({match.group().lower() for match in regex.finditer(text)})
        if words:
            out.append(finding(code, "INFO" if anchored else "REVIEW", CODES[code][1], where,
                               f"{name} {'anchored by a date in the entry' if anchored else 'with no date in the entry or its fields'}",
                               [f"\"{escape(word)}\"" for word in words[:6]]))
    words = sorted({match.group().lower() for match in TEMPORARY_RE.finditer(text)})
    if words:
        out.append(finding("RP-305", "REVIEW", CODES["RP-305"][1], where, "a temporary instruction stored in long-term memory",
                           [f"\"{escape(word)}\"" for word in words[:6]]))
    if entry["bad_date"]:
        out.append(finding("RP-304", "REVIEW", CODES["RP-304"][1], where, entry["bad_date"], []))
    modified = entry["modified"]
    if modified is not None:
        if modified.date() > asof.date():
            out.append(finding("RP-304", "REVIEW", CODES["RP-304"][1], where,
                               f"field {entry['date_basis']} ({iso(modified)}) is later than the as-of date", []))
        else:
            age = (asof.date() - modified.date()).days
            if age > horizon_days:
                out.append(finding("RP-303", "INFO", CODES["RP-303"][1], where,
                                   f"last modified {age} days before the as-of date (horizon {horizon_days} days)", []))
    if entry["chars"] > max_chars and entry["kind"] != "index":   # the index has its own limit (RP-105)
        out.append(finding("RP-107", "INFO", CODES["RP-107"][1], where,
                           f"{entry['chars']} characters: over the budget of {max_chars}", []))
    return out


def line_offsets(lines: list[str]) -> list[int]:
    """Byte offset of every line of the index, to tell what falls past the byte limit."""
    offsets: list[int] = []
    at = 0
    for line in lines:
        offsets.append(at)
        at += len(line.encode("utf-8")) + 1
    return offsets


def structure_findings(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """What the shape of the memory says: duplicates, index links, the load limit, frontmatter."""
    entries = snapshot["entries"]
    out: list[dict[str, Any]] = []
    groups: dict[str, list[str]] = {}
    for entry in entries.values():
        key = re.sub(r"\s+", " ", entry["text"]).strip().lower()
        if len(key) >= 40:
            groups.setdefault(key, []).append(entry["id"])
    for ids in groups.values():
        if len(ids) > 1:
            out.append(finding("RP-104", "INFO", CODES["RP-104"][1], ", ".join(sorted(ids)),
                               f"the same text in {len(ids)} entries", []))
    if snapshot["kind"] == "export":
        return out
    index = snapshot["index"]
    if index is None:
        out.append(finding("RP-101", "INFO", CODES["RP-101"][1], snapshot["root"],
                           "no MEMORY.md at the root: the memory files are not inventoried",
                           sorted(entries)[:MAX_EVIDENCE]))
        return out
    targets = snapshot["targets"]
    local = {target for target in targets if "://" not in target and not target.startswith(("mailto:", "#")) and not target.endswith("/")}
    broken = sorted(target for target in local if target not in entries
                    and not os.path.exists(os.path.join(snapshot["root_path"], target)))   # a picture or a file of another kind
    if broken:
        out.append(finding("RP-102", "REVIEW", CODES["RP-102"][1], index["id"],
                            f"{len(broken)} link(s) to a file that is not in the memory", broken[:MAX_EVIDENCE]))
    orphans = sorted(entry_id for entry_id, entry in entries.items() if entry["kind"] == "file" and entry_id not in targets)
    if orphans:
        out.append(finding("RP-103", "INFO", CODES["RP-103"][1], index["id"],
                           f"{len(orphans)} memory file(s) the index does not list", orphans[:MAX_EVIDENCE]))
    lines = index["text"].splitlines()   # a trailing newline ends the last line; it does not open one
    offsets = line_offsets(lines)
    size = len(index["text"].encode("utf-8"))
    dropped = list(dict.fromkeys(target for number, target in snapshot["links"]   # in the order they are linked
                                 if number > INDEX_LINES or (number - 1 < len(offsets) and offsets[number - 1] >= INDEX_BYTES)))
    if len(lines) > INDEX_LINES or size > INDEX_BYTES:
        out.append(finding("RP-105", "REVIEW" if dropped else "INFO", CODES["RP-105"][1], index["id"],
                           f"{len(lines)} lines, {size} bytes: over the limit of {INDEX_LINES} lines or {INDEX_BYTES} bytes",
                           dropped[:MAX_EVIDENCE]))
    for entry in sorted(entries.values(), key=lambda item: item["id"]):
        if entry["kind"] == "index":
            continue
        meta = entry["meta"]
        problems: list[str] = []
        if not meta:
            problems.append("no frontmatter")
        else:
            if not meta.get("name"):
                problems.append("no name")
            if not meta.get("description"):
                problems.append("no description")
            declared = type_of(meta)
            if declared and declared not in KNOWN_TYPES:
                problems.append(f"type {declared!r} is not one of {', '.join(KNOWN_TYPES)}")
            stem = os.path.splitext(entry["id"].rsplit("/", 1)[-1])[0]
            if meta.get("name") and meta["name"] != stem:
                problems.append(f"name {meta['name']!r} differs from the file name {stem!r}")
        if problems:
            out.append(finding("RP-106", "INFO", CODES["RP-106"][1], entry["id"], "frontmatter missing or incomplete", problems))
    return out


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
def counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    return {level: sum(1 for item in findings if item["severity"] == level) for level in ("CRITICAL", "REVIEW", "INFO")}


def verdict_of(findings: list[dict[str, Any]]) -> str:
    return "CLEAN" if not findings else {0: "CRITICAL", 1: "REVIEW", 2: "INFO"}[min(SEV_RANK[item["severity"]] for item in findings)]


def finish(report: dict[str, Any], findings: list[dict[str, Any]], fail_on: str) -> dict[str, Any]:
    """Sort by severity (stable), then verdict, counts and the exit code the --fail-on level gives."""
    findings = sorted(findings, key=lambda item: SEV_RANK[item["severity"]])
    report["verdict"] = verdict_of(findings)
    report["counts"] = counts(findings)
    report["fail_on"] = fail_on
    report["exit"] = EXIT_CLEAN
    if findings and SEV_RANK[fail_on.upper()] >= SEV_RANK[findings[0]["severity"]]:
        report["exit"] = EXIT_FINDINGS
    report["findings"] = findings
    return report


def inventory(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for entry in sorted(snapshot["entries"].values(), key=lambda item: item["id"]):
        rows.append({"id": entry["id"], "kind": entry["kind"], "chars": entry["chars"],
                     "type": type_of(entry["meta"]) or None, "source": source_of(entry["meta"]) or None,
                     "modified": iso(entry["modified"]), "fingerprint": entry["fingerprint"][:16]})
    return rows


def audit(snapshot: dict[str, Any], asof: datetime.datetime, horizon_days: int, max_chars: int, fail_on: str) -> dict[str, Any]:
    findings = structure_findings(snapshot)
    for entry in sorted(snapshot["entries"].values(), key=lambda item: item["id"]):
        findings.extend(entry_findings(entry, asof, horizon_days, max_chars))
    index = snapshot["index"]
    source = {"path": snapshot["root"], "kind": snapshot["kind"], "entries": len(snapshot["entries"]), "chars": snapshot["chars"],
              "index": index["id"] if index else None,
              "index_lines": len(index["text"].split("\n")) if index else None,
              "index_bytes": len(index["text"].encode("utf-8")) if index else None}
    report = {"tool": TOOL, "version": VERSION, "command": "audit", "asof": asof.date().isoformat(), "input": source,
              "summary": {"over_horizon": sum(1 for item in findings if item["code"] == "RP-303"),
                          "horizon_days": horizon_days, "max_entry_chars": max_chars},
              "notes": list(snapshot["notes"]), "entries": inventory(snapshot)}
    return finish(report, findings, fail_on)


def census(snapshot: dict[str, Any], asof: datetime.datetime) -> dict[str, Any]:
    """A snapshot file: fingerprints only. `diff` against it reports that an entry changed, not what."""
    entries = {entry_id: {"fingerprint": entry["fingerprint"], "type": type_of(entry["meta"]),
                          "source": source_of(entry["meta"]), "chars": entry["chars"]}
               for entry_id, entry in sorted(snapshot["entries"].items())}
    return {"tool": TOOL, "version": VERSION, "census": CENSUS_FORMAT, "command": "snapshot",
            "asof": asof.date().isoformat(), "root": snapshot["root"], "entries": entries,
            "warning": "fingerprints only: a diff against this file says that an entry changed, not what changed"}


def declared_of(entry: dict[str, Any]) -> tuple[str, str]:
    """(type, source) of an entry on either side: the metadata of a memory, or the fields of a snapshot."""
    if "meta" in entry:
        return type_of(entry["meta"]), source_of(entry["meta"])
    return str(entry.get("type") or ""), str(entry.get("source") or "")


def preview(text: str) -> str:
    """The first MAX_TEXT characters of a text as one line, redacted."""
    return str(sanitize(mask_personal(re.sub(r"\s+", " ", text).strip())))


def changed_lines(before: dict[str, Any], entry: dict[str, Any]) -> list[str]:
    """Up to MAX_DIFF_LINES changed lines of a changed entry, redacted; the first characters when the
    old text is unknown or too long to compare line by line."""
    if "text" not in before:
        return ["the old text is not in a snapshot file; the entry now reads: " + preview(entry["text"])]
    old_lines, new_lines = redact(before["text"]).split("\n"), redact(entry["text"]).split("\n")   # whole text: a PEM block is one span
    if len(old_lines) > MAX_DIFF_INPUT_LINES or len(new_lines) > MAX_DIFF_INPUT_LINES:
        return ["too many lines to compare line by line; the entry now reads: " + preview(entry["text"])]
    shown: list[str] = []
    for line in difflib.unified_diff(old_lines, new_lines, n=0, lineterm=""):
        if line[:1] in "+-" and line[:3] not in ("+++", "---"):
            shown.append(str(sanitize(mask_personal(line))))
            if len(shown) >= MAX_DIFF_LINES:
                break
    if not shown:
        shown = ["only whitespace or the declared name changed"]
    return shown


def carry_findings(entry_id: str, entry: dict[str, Any], hits: dict[str, Any],
                   old_hits: dict[str, Any] | None) -> list[dict[str, Any]]:
    """RP-405: what the new or changed text carries that the old text did not (every hit, when the
    old text is unknown), a new occurrence included when its evidence line repeats an old one."""
    out: list[dict[str, Any]] = []
    now, before = hits.get("_counts", {}), (old_hits or {}).get("_counts", {})
    for label, spec in LABELS.items():
        if label not in hits:
            continue
        known = set(old_hits.get(label, ())) if old_hits is not None else set()
        fresh = [line for line in hits[label] if line not in known]
        more = now.get(label, 0) - before.get(label, 0)
        if old_hits is not None and more > len(fresh):
            fresh.append(f"{now[label]} occurrence(s) now, {before.get(label, 0)} before")
        if fresh:
            out.append(finding("RP-405", severity_of(label, entry), CODES["RP-405"][1], entry_id,
                               f"{spec[1]}: new in this entry", fresh))
    return out



def diff_reports(old: dict[str, Any], new: dict[str, Any], asof: datetime.datetime, fail_on: str) -> dict[str, Any]:
    old_entries, new_entries = old["entries"], new["entries"]
    old_ids, new_ids = set(old_entries), set(new_entries)
    added, removed, common = sorted(new_ids - old_ids), sorted(old_ids - new_ids), old_ids & new_ids
    changed = [entry_id for entry_id in sorted(common) if old_entries[entry_id]["fingerprint"] != new_entries[entry_id]["fingerprint"]]
    findings: list[dict[str, Any]] = []
    if not any(new_entries[entry_id]["kind"] != "index" for entry_id in common):   # every memory directory has an index
        findings.append(finding("RP-407", "INFO", CODES["RP-407"][1], new["root"],
                                f"{len(old_entries)} old and {len(new_entries)} new entries, none in common", []))
    for entry_id in added:
        entry = new_entries[entry_id]
        if entry["kind"] == "index":
            findings.append(finding("RP-406", "INFO", CODES["RP-406"][1], entry_id, "index added since the reviewed snapshot", []))
            findings.extend(carry_findings(entry_id, entry, scan_text(entry["text"]), None))
            continue
        findings.append(finding("RP-401", "REVIEW", CODES["RP-401"][1], entry_id,
                                 f"added since the reviewed snapshot: {entry['chars']} characters", [preview(entry["text"])]))
        findings.extend(carry_findings(entry_id, entry, scan_text(entry["text"]), None))
    for entry_id in removed:
        before = old_entries[entry_id]
        known = preview(before["text"]) if "text" in before else "fingerprint " + str(before["fingerprint"])[:16]
        findings.append(finding("RP-402", "INFO", CODES["RP-402"][1], entry_id, "removed since the reviewed snapshot", [known]))
    for entry_id in changed:
        entry, before = new_entries[entry_id], old_entries[entry_id]
        old_hits = scan_text(before["text"]) if "text" in before else None
        hits = scan_text(entry["text"])
        if entry["kind"] == "index":
            findings.append(finding("RP-406", "INFO", CODES["RP-406"][1], entry_id, "index changed since the reviewed snapshot", []))
        elif declared_of(entry) != declared_of(before):
            findings.append(finding("RP-404", "REVIEW", CODES["RP-404"][1], entry_id,
                                    f"type {declared_of(before)[0] or '-'} -> {declared_of(entry)[0] or '-'}; "
                                    f"source {declared_of(before)[1] or '-'} -> {declared_of(entry)[1] or '-'}",
                                    changed_lines(before, entry)))
        else:
            findings.append(finding("RP-403", "REVIEW", CODES["RP-403"][1], entry_id, "changed since the reviewed snapshot",
                                    changed_lines(before, entry)))
        findings.extend(carry_findings(entry_id, entry, hits, old_hits))
    summary = {"added": len(added), "removed": len(removed), "changed": len(changed), "unchanged": len(common) - len(changed)}
    report = {"tool": TOOL, "version": VERSION, "command": "diff", "asof": asof.date().isoformat(),
              "old": {"path": old["root"], "kind": old["kind"], "entries": len(old_entries)},
              "new": {"path": new["root"], "kind": new["kind"], "entries": len(new_entries)}, "summary": summary}
    return finish(report, findings, fail_on)


# --------------------------------------------------------------------------
# Reading the two sides of a diff
# --------------------------------------------------------------------------
def load_side(argument: str, budget: list[int]) -> tuple[dict[str, Any], set[Path]]:
    """The old side of a diff: a snapshot file written by `snapshot`, else a memory (directory or export)."""
    path = Path(argument)
    try:
        info = path.lstat()
    except OSError as error:
        raise Refused(f"{argument}: cannot be read: {error.strerror or error}") from None
    if stat.S_ISREG(info.st_mode) and path.suffix.lower() == ".json":
        try:
            _label, entries = load_census(argument)
        except Refused:
            pass
        else:
            return {"kind": "census", "root": argument, "entries": entries, "index": None, "links": [], "targets": set(),
                    "files": len(entries), "chars": sum(item["chars"] for item in entries.values()
                                                         if isinstance(item.get("chars"), int) and not isinstance(item["chars"], bool)),
                    "notes": [], "paths": {resolved(path, argument)}}, {resolved(path, argument)}
    snapshot = load_snapshot(argument, budget)
    return snapshot, set(snapshot["paths"])


# --------------------------------------------------------------------------
# Rendering and output
# --------------------------------------------------------------------------
def json_text(report: dict[str, Any]) -> str:
    return json.dumps(scrub(report), ensure_ascii=True, indent=1) + "\n"


def render_finding(item: dict[str, Any], out: list[str]) -> None:
    out.append(f"[{item['severity']}] {item['code']} {item['title']}  ({item['where']})")
    if item["detail"]:
        out.append(f"   {item['detail']}")
    for line in item["evidence"]:
        out.append(f"   -> {line}")


def exit_line(report: dict[str, Any]) -> str:
    level = report["fail_on"].upper()
    state = "findings at " + level + " or above" if report["exit"] else "no finding at " + level + " or above"
    return f"exit: {report['exit']} ({state})"


def render_audit(report: dict[str, Any]) -> str:
    source = report["input"]
    out = [f"{TOOL} {VERSION}  audit  verdict: {report['verdict']}"]
    if source["kind"] == "dir":
        index = f"index {escape(source['index'])} ({source['index_lines']} lines, {source['index_bytes']} bytes)" if source["index"] else "no index"
        out.append(f"input: {escape(source['path'])} (directory) | entries: {source['entries']} | chars: {source['chars']} | {index}")
    else:
        out.append(f"input: {escape(source['path'])} (export) | entries: {source['entries']} | chars: {source['chars']}")
    summary = report["summary"]
    out.append(f"as of {report['asof']} | horizon {summary['horizon_days']} days | entry budget {summary['max_entry_chars']} characters"
               f" | entries past the horizon: {summary['over_horizon']}")
    tally = report["counts"]
    out.append(f"findings: CRITICAL {tally['CRITICAL']} | REVIEW {tally['REVIEW']} | INFO {tally['INFO']}")
    out.append(exit_line(report))
    if report["findings"]:
        out.append("")
        for item in report["findings"]:
            render_finding(item, out)
            out.append("")
    else:
        out.append("no finding")
    entries = report["entries"]
    if entries:
        width = min(48, max(len(row["id"]) for row in entries))
        out.append("inventory:")
        for row in entries[:MAX_TEXT_INVENTORY]:
            out.append(f"  {escape(row['id']):<{width}}  {row['chars']:>6} chars  type {escape(row['type'] or '-'):<10}"
                       f"  modified {row['modified'] or '-':<19}  fp {row['fingerprint']}")
        if len(entries) > MAX_TEXT_INVENTORY:
            out.append(f"  … {len(entries) - MAX_TEXT_INVENTORY} more in the JSON report")
    if report["notes"]:
        out.append("notes:")
        for note in report["notes"]:
            out.append(f"  - {escape(note)}")
    return "\n".join(out) + "\n"


def render_diff(report: dict[str, Any]) -> str:
    out = [f"{TOOL} {VERSION}  diff  verdict: {report['verdict']}"]
    for side in ("old", "new"):
        item = report[side]
        out.append(f"{side}: {escape(item['path'])} ({item['kind']}, {item['entries']} entries)")
    summary = report["summary"]
    out.append(f"added {summary['added']} | removed {summary['removed']} | changed {summary['changed']} | unchanged {summary['unchanged']}")
    tally = report["counts"]
    out.append(f"findings: CRITICAL {tally['CRITICAL']} | REVIEW {tally['REVIEW']} | INFO {tally['INFO']}")
    out.append(exit_line(report))
    if report["findings"]:
        out.append("")
        for item in report["findings"]:
            render_finding(item, out)
            out.append("")
    else:
        out.append("no change: every entry carries the fingerprint it had")
    return "\n".join(out) + "\n"


def render_census(report: dict[str, Any]) -> str:
    out = [f"{TOOL} {VERSION}  snapshot  as of {report['asof']}", f"root: {escape(report['root'])}"]
    for entry_id, item in report["entries"].items():
        out.append(f"  {escape(entry_id)}  fp {item['fingerprint']}  {item['chars']} chars  type {escape(item['type'] or '-')}")
    out.append("fingerprints only: a diff against this file says that an entry changed, not what changed")
    return "\n".join(out) + "\n"


def emit(rendered: str, out: str | None, force: bool, inputs: set[Path]) -> None:
    """Print the report, or write it to a file that is never an input, never a symbolic link, and
    never overwritten without --force."""
    if not out:
        if out == "":
            raise Refused("--out: an empty path: not written")
        sys.stdout.write(rendered)
        return
    target = Path(out)
    try:
        resolved = target.resolve(strict=False)
        if resolved is not None:
            if resolved in inputs:
                raise Refused(f"--out {out}: that is an input")
            for parent in inputs:
                if resolved.is_relative_to(parent) and parent != resolved:
                    raise Refused(f"--out {out}: inside the audited directory {parent}")
        if target.is_symlink():
            raise Refused(f"--out {out}: a symbolic link: not written through")
        if target.exists():
            if not target.is_file():
                raise Refused(f"--out {out}: not a regular file: not overwritten")
            if not force:
                raise Refused(f"--out {out}: exists: pass --force to overwrite")
            handle = os.open(target, os.O_WRONLY | os.O_NOFOLLOW)   # not truncated before the inode check below
        else:
            handle = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    except (OSError, RuntimeError) as error:
        raise Refused(f"--out {out}: cannot be written: {error}") from None
    try:
        info = os.fstat(handle)
        if (info.st_dev, info.st_ino) in _READ_INODES:   # a hard link to a file that was read
            os.close(handle)
            raise Refused(f"--out {out}: that is an input (a hard link to a file that was read)")
        os.ftruncate(handle, 0)
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(rendered)
    except OSError as error:
        raise Refused(f"--out {out}: cannot be written: {error.strerror or error}") from None


def resolve_asof(value: str | None) -> datetime.datetime:
    """The as-of date at midnight UTC: today, or the one given."""
    if value is None:
        return datetime.datetime.now(datetime.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None)
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise Refused(f"--asof {value}: not a date in YYYY-MM-DD form") from None   # one form on every Python version
    try:
        return datetime.datetime.combine(datetime.date.fromisoformat(value), datetime.time())
    except ValueError:
        raise Refused(f"--asof {value}: not a date") from None


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------
def whole_number(value: str) -> int:
    """An option that must be a plain whole number: `1_0` and `1e3` are refused, not read as 10 and 1000."""
    if not re.fullmatch(r"\d+", value):
        raise argparse.ArgumentTypeError("a whole number")
    return int(value)


def _report_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text", help="report format (default: text)")
    parser.add_argument("--out", metavar="FILE", help="write the report to FILE instead of stdout; never overwritten without --force")
    parser.add_argument("--force", action="store_true", help="overwrite an existing --out file")
    parser.add_argument("--asof", metavar="YYYY-MM-DD", help="the date ages are computed from (default: today, UTC)")
    parser.add_argument("--fail-on", choices=("critical", "review", "info"), default="review",
                        help="exit 1 when a finding of this severity or higher is present (default: review)")


def _memory_argument(parser: argparse.ArgumentParser, role: str) -> None:
    if role == "new":
        parser.add_argument("new", metavar="NEW", help="the memory now: a directory or a .json export (not a snapshot file)")
    else:
        parser.add_argument("path", metavar="PATH", help="a memory directory (markdown files, MEMORY.md at the root as the index) or a .json export")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL, description="What an agent's saved memory actually carries: audit a memory directory or a JSON "
                               "memory export, fingerprint it, and diff it against a reviewed snapshot. Offline, "
                               "read-only (a file is written only with --out), Python standard library only.")
    parser.add_argument("--version", action="version", version=f"{TOOL} {VERSION}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="{audit,diff,snapshot}")
    audit_parser = commands.add_parser("audit", help="audit a memory directory or a JSON memory export")
    _memory_argument(audit_parser, "old")
    _report_options(audit_parser)
    audit_parser.add_argument("--horizon-days", type=whole_number, default=DEFAULT_HORIZON_DAYS, metavar="N",
                              help=f"age in days past which a dated entry is reported (default: {DEFAULT_HORIZON_DAYS})")
    audit_parser.add_argument("--max-entry-chars", type=whole_number, default=DEFAULT_MAX_ENTRY_CHARS, metavar="N",
                              help=f"characters past which an entry is reported (default: {DEFAULT_MAX_ENTRY_CHARS})")
    diff_parser = commands.add_parser("diff", help="compare a reviewed snapshot with the memory now")
    diff_parser.add_argument("old", metavar="OLD", help="the reviewed side: a directory, an export, or a file written by snapshot")
    _memory_argument(diff_parser, "new")
    _report_options(diff_parser)
    snapshot_parser = commands.add_parser("snapshot", help="write the fingerprints of a memory, to diff against later")
    _memory_argument(snapshot_parser, "old")
    snapshot_parser.add_argument("-f", "--format", choices=("text", "json"), default="json",
                                help="what is printed to stdout (the file is always JSON)")
    snapshot_parser.add_argument("--out", metavar="FILE", help="the snapshot file to write; never overwritten without --force")
    snapshot_parser.add_argument("--force", action="store_true", help="overwrite an existing --out file")
    snapshot_parser.add_argument("--asof", metavar="YYYY-MM-DD", help="recorded in the file (default: today, UTC)")
    return parser


def run(args: argparse.Namespace) -> tuple[int, str, str | None, set[Path]]:
    """(exit code, what to print or write, --out target, the input paths)."""
    asof = resolve_asof(args.asof)
    if args.command == "audit":
        if not 1 <= args.horizon_days <= 36500:
            raise Refused(f"--horizon-days {args.horizon_days}: between 1 and 36500")
        if not 100 <= args.max_entry_chars <= 10000000:
            raise Refused(f"--max-entry-chars {args.max_entry_chars}: between 100 and 10000000")
        snapshot = load_snapshot(args.path, [0])
        report = audit(snapshot, asof, args.horizon_days, args.max_entry_chars, args.fail_on)
        inputs = set(snapshot["paths"])
    else:
        old, inputs = load_side(args.old, [0])
        new = load_snapshot(args.new, [0])
        inputs |= set(new["paths"])
        report = diff_reports(old, new, asof, args.fail_on)
    rendered = json_text(report) if args.format == "json" else (render_audit(report) if args.command == "audit" else render_diff(report))
    return report["exit"], rendered, args.out, inputs


def snapshot_command(args: argparse.Namespace) -> int:
    """`snapshot` reports no finding (audit first); it pins fingerprints. Exit 0."""
    snapshot = load_snapshot(args.path, [0])
    report = census(snapshot, resolve_asof(args.asof))
    emit(json_text(report), args.out, args.force, set(snapshot["paths"]))
    if args.out:
        shown = json_text(report) if args.format == "json" else render_census(report)
        sys.stdout.write(shown if args.format == "json" else shown + f"-> written to {escape(args.out)}\n")
    return EXIT_CLEAN


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):   # a non-UTF-8 locale must not turn a report into a crash
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    _READ_INODES.clear()
    try:
        if args.command == "snapshot":
            return snapshot_command(args)
        code, rendered, out, inputs = run(args)
        emit(rendered, out, args.force, inputs)
        return code
    except Refused as error:
        sys.stderr.write(f"{TOOL}: refused: {sanitize(str(error))}\n")
        return EXIT_USAGE
    except OSError as error:
        sys.stderr.write(f"{TOOL}: cannot write the report: {error.strerror or error}\n")
        return EXIT_USAGE
    except Exception as error:   # a crash must never pass for a clean audit
        sys.stderr.write(f"{TOOL}: internal error: {type(error).__name__}: {sanitize(str(error))}; no report\n")
        return EXIT_INTERNAL


if __name__ == "__main__":
    sys.exit(main())
