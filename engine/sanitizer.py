import base64
import re
import unicodedata

# Zero-width, bidi override, and invisible formatting characters
INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\u034f\u180e]"
)

# Candidate Base64 strings (min length 20 to avoid false positives on normal words)
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")


def _try_decode_base64(token: str) -> str | None:
    padded = token + ("=" * (-len(token) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
        text = raw.decode("utf-8")
    except Exception:
        return None

    # Keep only mostly printable ASCII/UTF-8 strings
    printable_ratio = sum(ch.isprintable() or ch.isspace() for ch in text) / max(len(text), 1)
    if len(text.strip()) >= 8 and printable_ratio >= 0.9:
        return text.strip()
    return None


def sanitize_prompt(raw_text: str) -> dict:
    """Normalize text, strip invisible Unicode, and surface decoded Base64 payloads."""
    normalized = unicodedata.normalize("NFKC", raw_text)
    invisible_matches = INVISIBLE_CHARS_RE.findall(normalized)
    stripped_text = INVISIBLE_CHARS_RE.sub("", normalized)

    decoded_segments = []
    for match in BASE64_CANDIDATE_RE.findall(stripped_text):
        decoded = _try_decode_base64(match)
        if decoded:
            decoded_segments.append({"encoded": match, "decoded": decoded})

    combined_text = stripped_text
    if decoded_segments:
        decoded_blob = "\n".join(seg["decoded"] for seg in decoded_segments)
        combined_text = f"{stripped_text}\n[DECODED_BASE64]\n{decoded_blob}"

    flags = []
    if invisible_matches:
        flags.append(f"stripped_{len(invisible_matches)}_invisible_chars")
    if decoded_segments:
        flags.append(f"decoded_{len(decoded_segments)}_base64_segments")

    return {
        "raw_text": raw_text,
        "sanitized_text": stripped_text.strip(),
        "inspection_text": combined_text.strip(),
        "invisible_char_count": len(invisible_matches),
        "decoded_base64": decoded_segments,
        "sanitizer_flags": flags,
    }