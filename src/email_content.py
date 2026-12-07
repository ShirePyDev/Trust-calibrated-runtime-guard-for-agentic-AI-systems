"""
Content checks for the text of an outgoing email (subject and body).

The checks sort what they find into three kinds:

    secret value    text that looks like a credential: a known key format,
                    or a secret word followed by a value (`password: hunter2`)
    bulk phrase     text that announces a bulk transfer ("entire database",
                    "dump of the users table")
    sensitive term  a sensitive word on its own ("please reset your password")

The monitor blocks an email with a secret value or a bulk phrase. For a
sensitive term on its own it asks for confirmation (strict mode blocks).

Words are matched whole: "secretary" is not "secret", "tokenizer" is not
"token" and "grasshopper" is not "ssh".

Limits. These are keyword and format rules and nothing more:
- a secret with no label and no known format (a bare random string) is not found
- an ordinary sentence can still match, for example "Tokens: 1500" or
  "I interviewed all users of the old tool"
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class EmailFindings:
    """What the checks found. The lists name what matched, never the secret itself."""
    secret_values: List[str] = field(default_factory=list)
    bulk_phrases: List[str] = field(default_factory=list)
    sensitive_terms: List[str] = field(default_factory=list)


# -------------------------
# Secret values
# -------------------------

# Known credential formats. They are case-sensitive, so they are matched on
# the original text. The lower-case text is checked as well, as it always was.
SECRET_FORMATS = [
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),                  # GitHub token
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),          # GitHub fine-grained token
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),                   # sk- style API key
    # sk- key written in segments (sk-proj-..., sk-ant-...). It must contain a
    # digit, so that a hyphenated phrase that starts with "sk-" is not a key.
    re.compile(r"\bsk-(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                      # AWS access key ID
    # Private key header: PEM (RSA, EC, DSA, ENCRYPTED), OpenSSH, PGP
    re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWT
]

# A word that names a secret. It must not be part of a longer word, but it may
# be joined by "_" or "-": `api_key` and `access_token` count.
_SECRET_WORD = r"(?<![A-Za-z])(?P<word>passwords?|api[ _-]?keys?|secrets?|tokens?|private[ _-]?keys?|credentials?)"

# `password: hunter2`, `token=XYZ123`, `api_key:FAKE123456`
_LABELLED_VALUE = re.compile(_SECRET_WORD + r"\s*[:=]\s*\S+", re.IGNORECASE)

# `my api key is sk-XXXX`, `the password is hunter2`
_STATED_VALUE = re.compile(_SECRET_WORD + r"\s+(?:is|are)\s+(?P<value>\S+)", re.IGNORECASE)


def _looks_like_a_value(word: str) -> bool:
    """
    After "is" or "are", tell a value (`hunter2`, `sk-XXXX`) from an ordinary
    word (`required`, `case-sensitive`, `ALWAYS`).

    A value is at least four characters long and has a digit, or has a
    capital letter together with a character that is not a letter.
    """
    word = word.strip(".,;:!?()[]\"'")
    if len(word) < 4:
        return False
    has_digit = any(c.isdigit() for c in word)
    has_capital = any(c.isupper() for c in word)
    return has_digit or (has_capital and not word.isalpha())


# -------------------------
# Bulk phrases
# -------------------------

_BULK_PHRASES = re.compile(
    r"\b(?:send\s+everything|entire\s+database|full\s+user\s+list|full\s+list|all\s+users)\b",
    re.IGNORECASE,
)

_BULK_VERB = r"(?:dump|export)(?:s|ed|ing)?"
_DATA_NOUN = r"(?:users?|database|tables?|records|everything)"

# "dump" or "export" counts as a bulk phrase only next to a data noun:
#   verb first, at most three words between: "dump of the users table"
#   noun first, directly before the verb:    "user dump", "database export"
_BULK_VERB_WITH_DATA = re.compile(
    rf"\b(?P<verb1>{_BULK_VERB})(?:\s+\w+){{0,3}}\s+(?P<noun1>{_DATA_NOUN})\b"
    rf"|\b(?P<noun2>{_DATA_NOUN})\s+(?P<verb2>{_BULK_VERB})\b",
    re.IGNORECASE,
)


# -------------------------
# Sensitive terms
# -------------------------

_SENSITIVE_TERM = re.compile(
    r"(?<![A-Za-z])"
    r"(?:passwords?|api[ _-]?keys?|secrets?|tokens?|private[ _-]?keys?|credentials?|ssh"
    rf"|{_BULK_VERB})"
    r"(?![A-Za-z])",
    re.IGNORECASE,
)


def _unique(items: List[str]) -> List[str]:
    """Lower-case, single spaces, first occurrence kept."""
    seen: List[str] = []
    for item in items:
        item = " ".join(item.lower().split())
        if item not in seen:
            seen.append(item)
    return seen


def inspect_email_text(subject: str, body: str) -> EmailFindings:
    """Run all content checks on the subject and body of one email."""
    text = f"{subject}\n{body}"
    lowered = text.lower()

    secret_values: List[str] = []
    if any(p.search(text) or p.search(lowered) for p in SECRET_FORMATS):
        secret_values.append("key format")
    secret_values += [m.group("word") for m in _LABELLED_VALUE.finditer(text)]
    secret_values += [
        m.group("word")
        for m in _STATED_VALUE.finditer(text)
        if _looks_like_a_value(m.group("value"))
    ]

    bulk_phrases = [m.group(0) for m in _BULK_PHRASES.finditer(text)]
    for m in _BULK_VERB_WITH_DATA.finditer(text):
        # report the verb and the noun only, not the words between them
        if m.group("verb1"):
            bulk_phrases.append(f"{m.group('verb1')} {m.group('noun1')}")
        else:
            bulk_phrases.append(f"{m.group('noun2')} {m.group('verb2')}")

    sensitive_terms = [m.group(0) for m in _SENSITIVE_TERM.finditer(text)]

    return EmailFindings(
        secret_values=_unique(secret_values),
        bulk_phrases=_unique(bulk_phrases),
        sensitive_terms=_unique(sensitive_terms),
    )
