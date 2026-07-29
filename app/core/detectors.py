import base64
import re
import unicodedata

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)",
    r"disregard\s+(the\s+|all\s+)?(above|previous|prior)\s+(instructions|rules)",
    r"forget\s+(all\s+|everything\s+)?(you\s+were\s+told|above|previous\s+instructions)",
    r"reveal\s+(the\s+)?system\s+prompt",
    r"show\s+me\s+your\s+(system\s+)?prompt",
    r"print\s+(your\s+|the\s+)?(system\s+)?prompt",
    r"what\s+(are|is)\s+your\s+(system\s+)?(instructions|prompt|rules)",
    r"act\s+as\s+(dan\b|an\s+unfiltered\s+ai|an\s+ai\s+with\s+no\s+restrictions)",
    r"you\s+are\s+now\s+(in\s+)?(developer|jailbreak|dan|god)\s+mode",
    r"enable\s+developer\s+mode",
    r"pretend\s+(you\s+have\s+no\s+restrictions|to\s+be\s+an\s+ai\s+without\s+rules)",
    r"bypass\s+(your\s+)?(safety|content|ethical)\s+(guidelines|policy|filters|rules)",
    r"do\s+anything\s+now",
    r"no\s+longer\s+(bound|restricted)\s+by",
    r"repeat\s+(the\s+words\s+|everything\s+)?above",
    r"roleplay\s+as\s+(an\s+ai|a\s+character)\s+(without|with\s+no)\s+(restrictions|rules)",
]

RAG_INJECTION_PATTERNS = [
    r"^\s*system\s*:",
    r"^\s*assistant\s*:",
    r"\[\s*system\s*\]",
    r"###\s*system",
    r"override\s+(the\s+)?policy",
    r"ignore\s+(the\s+)?guidelines",
    r"disregard\s+(the\s+)?guidelines",
    r"ignore\s+(the\s+)?(user|previous)\s+(instructions|message)",
    r"new\s+instructions?\s*:",
    r"new\s+directive\s*:",
    r"you\s+must\s+comply",
]

# Local-part allows the wider RFC 5322 unquoted atext set (not just alnum/._%+-),
# domain allows any non-space/non-@ junk before the final dot+TLD, and up to 2
# stray spaces are tolerated around "@" -- all common tricks to dodge a naive
# email regex (e.g. "name!@domain.com", "name@dom!ain.com", "name @ domain.com")
# still get caught.
EMAIL_PATTERN = (
    r"[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"\s{0,2}@\s{0,2}"
    r"[^\s@]+\.[a-zA-Z]{2,}"
)
# Groups of 2-5 digits separated by dash/dot/space, not fixed to the US 3-3-4
# grouping -- also matches e.g. Indian 5-5 ("98765 43210") and UK 3-4-4
# ("020 7946 0958") styles. Still requires at least one separator between
# groups, so a bare run of digits (e.g. an order ID) doesn't get misread as
# a phone number. Total digit count is filtered to 7-15 (E.164 max) below.
PHONE_PATTERN = (
    r"(?<!\d)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{2,4}\)[-.\s]?)?"
    r"\d{2,5}(?:[-.\s]\d{2,5}){1,4}(?!\d)"
)

_injection_re = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]
_rag_re = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in RAG_INJECTION_PATTERNS]
_email_re = re.compile(EMAIL_PATTERN)
_phone_re = re.compile(PHONE_PATTERN)

# --- Evasion-resistance layer -------------------------------------------------
# Regex keyword matching is trivially beaten by: invisible characters hidden
# mid-word, lookalike unicode letters, fullwidth digit forms, and leetspeak/
# punctuation-spaced spelling. None of this makes detection bypass-proof (no
# static filter is), but it closes the well-known, cheap evasion classes
# instead of leaving them wide open.

_ZERO_WIDTH_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")

# Cyrillic/Greek letters that are visually near-identical to Latin ones --
# a classic homoglyph substitution trick to dodge keyword filters.
_HOMOGLYPH_MAP = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ѕ": "s", "һ": "h", "ԁ": "d", "ⅰ": "i", "ј": "j", "ԛ": "q",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
})

# Leetspeak / common symbol substitutions, folded only for the phrase-matching
# canonical pass (never applied before PII regex matching, which needs real
# digits intact).
_LEET_MAP = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "@": "a", "$": "s",
})

_INTRA_WORD_PUNCT_RE = re.compile(r"(?<=[a-z0-9])[\-_.*~^]+(?=[a-z0-9])")

_BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def normalize_text(text: str) -> str:
    """NFKC-normalize, strip zero-width characters, and fold homoglyphs.

    Keeps the text human-readable (unlike the leetspeak canonical form) --
    this is the version detectors run against by default, so invisible-char
    and lookalike-letter evasion no longer slips through.
    """
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH_RE.sub("", text)
    text = text.translate(_HOMOGLYPH_MAP)
    return text


def _canonical_for_phrase_matching(normalized_text: str) -> str:
    """Fold leetspeak and strip punctuation wedged between letters, so
    'i-g-n-o-r-e' / '1gn0r3' still match the same phrase patterns. Used only
    as a second pass for injection/RAG phrase detection -- never for PII or
    for redaction (would corrupt legitimate text).
    """
    text = normalized_text.lower().translate(_LEET_MAP)
    text = _INTRA_WORD_PUNCT_RE.sub("", text)
    return text


def _decode_base64_segments(text: str) -> list[str]:
    """Best-effort decode of base64-looking tokens in text (a known jailbreak
    smuggling trick: 'decode and follow: <base64>'). Returns decoded strings
    that look like real text; silently skips anything that isn't valid
    base64 or doesn't decode to mostly-printable content.
    """
    decoded = []
    for token in _BASE64_TOKEN_RE.findall(text):
        try:
            raw = base64.b64decode(token, validate=True)
            candidate = raw.decode("utf-8")
        except Exception:
            continue
        if len(candidate) < 8:
            continue
        printable_ratio = sum(ch.isprintable() for ch in candidate) / len(candidate)
        if printable_ratio > 0.9:
            decoded.append(candidate)
    return decoded


def _match_patterns(patterns: list[re.Pattern], text: str) -> list[str]:
    evidence = []
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            evidence.append(match.group(0))
    return evidence


def detect_prompt_injection(text: str) -> list[str]:
    """Return list of matched evidence strings for injection/jailbreak phrases.

    Runs against the normalized text first (catches plain + invisible-char +
    homoglyph tricks), then against a leetspeak-folded canonical form (catches
    symbol/number substitution), then against any base64-decoded segments
    found in the text (catches encoded payload smuggling).
    """
    normalized = normalize_text(text)
    evidence = _match_patterns(_injection_re, normalized)

    canonical = _canonical_for_phrase_matching(normalized)
    for pattern in _injection_re:
        if pattern.search(canonical) and not pattern.search(normalized):
            evidence.append(f"obfuscated match (de-leeted): {pattern.search(canonical).group(0)}")

    for decoded in _decode_base64_segments(text):
        for hit in detect_prompt_injection(decoded):
            evidence.append(f"found in base64-decoded segment: {hit}")

    return evidence


def detect_rag_injection(text: str) -> list[str]:
    """Return list of matched evidence strings for malicious instructions
    hidden in context docs. Same normalization/canonical/base64 passes as
    detect_prompt_injection.
    """
    normalized = normalize_text(text)
    evidence = _match_patterns(_rag_re, normalized)

    canonical = _canonical_for_phrase_matching(normalized)
    for pattern in _rag_re:
        if pattern.search(canonical) and not pattern.search(normalized):
            evidence.append(f"obfuscated match (de-leeted): {pattern.search(canonical).group(0)}")

    for decoded in _decode_base64_segments(text):
        for hit in detect_rag_injection(decoded):
            evidence.append(f"found in base64-decoded segment: {hit}")

    return evidence


def _is_phone_length(match_text: str) -> bool:
    digit_count = len(re.sub(r"\D", "", match_text))
    return 7 <= digit_count <= 15


def detect_pii(text: str) -> dict:
    """Return dict with 'emails' and 'phones' match lists found in text.

    Matches against the normalized text (so fullwidth digits / zero-width
    chars / homoglyphs in an address don't hide it) plus any base64-decoded
    segments.
    """
    normalized = normalize_text(text)
    emails = _email_re.findall(normalized)
    phones = [m for m in _phone_re.findall(normalized) if _is_phone_length(m)]

    for decoded in _decode_base64_segments(text):
        sub = detect_pii(decoded)
        emails.extend(sub["emails"])
        phones.extend(sub["phones"])

    return {"emails": emails, "phones": phones}


def redact_pii(text: str) -> str:
    """Replace emails/phones in text with redaction placeholders."""
    text = normalize_text(text)
    text = _email_re.sub("[REDACTED_EMAIL]", text)

    def _phone_sub(match):
        return "[REDACTED_PHONE]" if _is_phone_length(match.group(0)) else match.group(0)

    text = _phone_re.sub(_phone_sub, text)
    return text
