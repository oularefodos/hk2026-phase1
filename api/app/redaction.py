"""Secret masking, done BEFORE anything is stored (hot table, archives, logs).

Each rule replaces the secret value by a marker such as `[REDACTED:password]`. The marker always
starts with `[`, so "password=[REDACTED:password]" no longer looks like a clear-text secret.
Four kinds are counted, as in hk_secret_redactions_total{kind}: token, password, cookie, key.

The rules look for the *shape* of a secret (header names, key=value pairs, well-known key
formats, PEM blocks, long random-looking strings). They never look for a specific test value.
"""

from __future__ import annotations

import re
from collections import Counter

_FLAGS = re.IGNORECASE

# Order matters: the most specific shapes first, the generic catch-all last.
RULES: list[tuple[str, re.Pattern, str]] = [
    # PEM private key blocks (also an unterminated BEGIN ... until the end of the text)
    ("key", re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END[A-Z0-9 ]*PRIVATE KEY-----|$)", re.S | _FLAGS),
     "[REDACTED:key]"),
    # Authorization headers: Bearer / Basic / Token / Digest
    ("token", re.compile(r"\b(bearer|basic|token|digest)(\s+)[A-Za-z0-9._~+/=:-]{6,}", _FLAGS), r"\1\2[REDACTED:token]"),
    # JSON Web Tokens anywhere
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*){0,2}"), "[REDACTED:token]"),
    # credentials inside a URL: scheme://user:password@host
    ("password", re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s@/]+@", _FLAGS), r"\1[REDACTED:password]@"),
    # Cookie / Set-Cookie headers: every name=value pair except cookie attributes
    ("cookie", re.compile(
        r"(\b(?:set-)?cookie\s*[:=]\s*)(.+?)(?=$|\s(?:path|domain|expires|max-age|httponly|secure|samesite)\b|[\r\n])",
        _FLAGS), None),
    # session-like names outside a Cookie header
    ("cookie", re.compile(
        r"(\b[\"']?(?:session[_-]?id|sessionid|sess[_-]?id|sid|phpsessid|jsessionid|connect\.sid|session)[\"']?\s*[=:]\s*)"
        r"(\"[^\"]*\"|'[^']*'|[^\s;,&\[\]]+)", _FLAGS), r"\1[REDACTED:cookie]"),
    # passwords: password=..., pwd: ..., "passwd": "...", mot de passe : ...
    ("password", re.compile(
        r"(\b[\"']?(?:password|passwd|passphrase|pass|pwd|mot[ _-]?de[ _-]?passe|mdp|secret)[\"']?\s*[=:]\s*)"
        r"(\"[^\"]*\"|'[^']*'|[^\s,;&\[\]]+)", _FLAGS), r"\1[REDACTED:password]"),
    # API keys and other key=value secrets
    ("key", re.compile(
        r"(\b[\"']?(?:api[_-]?key|apikey|x-api-key|access[_-]?key(?:[_-]?id)?|secret[_-]?(?:access[_-]?)?key|"
        r"private[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key)[\"']?\s*[=:]\s*)"
        r"(\"[^\"]*\"|'[^']*'|[^\s,;&\[\]]+)", _FLAGS), r"\1[REDACTED:key]"),
    # token=..., access_token: ..., refresh-token=...
    ("token", re.compile(
        r"(\b[\"']?(?:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|csrf[_-]?token|xsrf[_-]?token|"
        r"token|jwt|otp)[\"']?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&\[\]]+)", _FLAGS), r"\1[REDACTED:token]"),
    # well-known key formats (cloud, payment, code hosting, chat)
    ("key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:key]"),
    ("key", re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{6,}\b"), "[REDACTED:key]"),
    ("key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "[REDACTED:key]"),
    ("token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,})\b"),
     "[REDACTED:token]"),
    # catch-all: a long random-looking string (letters AND digits, 32+ characters) is treated as a token
    ("token", re.compile(r"(?<![A-Za-z0-9+/_=-])(?=[A-Za-z0-9+/_=-]*\d)(?=[A-Za-z0-9+/_=-]*[A-Za-z])"
                         r"[A-Za-z0-9+/_=-]{32,}(?![A-Za-z0-9+/_=-])"), "[REDACTED:token]"),
]

# Cheap pre-filter: a text that matches none of these words cannot hold a secret for our rules.
TRIGGER = re.compile(
    r"private key|bearer|basic|token|digest|eyJ|://|cookie|sess|sid|pass|pwd|mot.?de.?passe|mdp|secret|key|jwt|otp|"
    r"AKIA|ASIA|_live_|_test_|AIza|gh[pousr]_|github_pat|xox|[A-Za-z0-9+/_=-]{32,}", _FLAGS)

_COOKIE_PAIR = re.compile(r"([^\s=;,]+)(\s*=\s*)([^;\s]+)")
_COOKIE_ATTRS = frozenset({"path", "domain", "expires", "max-age", "httponly", "secure", "samesite"})


def _mask_cookie_header(match: re.Match) -> str:
    def pair(m: re.Match) -> str:
        if m.group(1).lower() in _COOKIE_ATTRS or m.group(3).startswith("[REDACTED:"):
            return m.group(0)
        return f"{m.group(1)}{m.group(2)}[REDACTED:cookie]"
    value = match.group(2)
    if "=" not in value:  # "Cookie: abc123" : the whole value is the secret
        return match.group(1) + ("[REDACTED:cookie]" if not value.startswith("[REDACTED:") else value)
    return match.group(1) + _COOKIE_PAIR.sub(pair, value)


def redact(text: str) -> tuple[str, Counter]:
    """Return (masked text, Counter of masked secrets by kind)."""
    found: Counter = Counter()
    if not text or not TRIGGER.search(text):
        return text, found
    for kind, pattern, replacement in RULES:
        if replacement is None:
            new_text, count = pattern.subn(_mask_cookie_header, text)
            count = new_text.count("[REDACTED:cookie]") - text.count("[REDACTED:cookie]")
        else:
            new_text, count = pattern.subn(replacement, text)
            if count:
                # a rule may hit a value that an earlier rule already masked: count only real changes
                count = new_text.count(f"[REDACTED:{kind}]") - text.count(f"[REDACTED:{kind}]") if new_text != text else 0
        if count > 0:
            found[kind] += count
        text = new_text
    return text, found


class CachedRedactor:
    """Logs repeat the same texts a lot: remember the result of the last texts (bounded)."""

    def __init__(self, size: int = 20_000):
        self.size = size
        self.cache: dict[str, tuple[str, Counter]] = {}

    def __call__(self, text: str) -> tuple[str, Counter]:
        hit = self.cache.get(text)
        if hit is not None:
            return hit
        result = redact(text)
        if len(self.cache) >= self.size:
            self.cache.clear()
        self.cache[text] = result
        return result
