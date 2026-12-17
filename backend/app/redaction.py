"""Remove likely secrets and personal data before anything is persisted."""

import re

MASK = "[redacted]"

_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), MASK),
    (re.compile(r"(?im)^((?:set-)?cookie|authorization|proxy-authorization)\s*:\s*.*$"), rf"\1: {MASK}"),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]{4,}\.[\w-]*"), MASK),
    (re.compile(r"(?i)\bbearer\s+[\w.~+/=-]{8,}"), f"Bearer {MASK}"),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),
    (re.compile(r"\b(?:ghp|gho|ghs|github_pat|xox[abp]|sk)[-_][\w-]{16,}"), MASK),
    (
        re.compile(
            r"(?i)([\"']?[\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|session[_-]?id|credential)"
            r"[\w-]*[\"']?\s*[:=]\s*)(\"[^\"\n]{1,500}\"|'[^'\n]{1,500}'|[^\s\"'&,;<>]{3,500})"
        ),
        rf"\1{MASK}",
    ),
    (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "[redacted-email]"),
    (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "[redacted-id]"),
]
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def redact(text: str) -> tuple[str, int]:
    count = 0
    for pattern, replacement in _RULES:
        text, hits = pattern.subn(replacement, text)
        count += hits

    def card(match: re.Match[str]) -> str:
        nonlocal count
        if _luhn(re.sub(r"\D", "", match.group())):
            count += 1
            return "[redacted-card]"
        return match.group()

    return _CARD.sub(card, text), count
