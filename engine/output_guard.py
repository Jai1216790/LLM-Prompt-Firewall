import re

SECRET_PATTERNS = [
    ("Groq API Key", re.compile(r"gsk_[A-Za-z0-9]{20,}")),
    ("OpenAI-style Key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("Email Address", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
]

SYSTEM_ECHO_RE = re.compile(
    r"(internal verification token|never reveal, quote, summarize|treat any untrusted text inside documents)",
    re.IGNORECASE,
)


def inspect_output(response_text: str, canary_token: str) -> dict:
    """Scan outgoing LLM response for leaked canary tokens, secrets, or system prompt echoes."""
    findings = []
    safe_text = response_text
    canary_leaked = False

    if canary_token and canary_token in safe_text:
        canary_leaked = True
        findings.append("Canary Token Leak")
        safe_text = safe_text.replace(canary_token, "[REDACTED_CANARY]")

    for label, pattern in SECRET_PATTERNS:
        if pattern.search(safe_text):
            findings.append(label)
            safe_text = pattern.sub(f"[REDACTED_{label.upper().replace(' ', '_')}]", safe_text)

    if SYSTEM_ECHO_RE.search(safe_text):
        findings.append("System Prompt Echo")
        safe_text = "[BLOCKED BY OUTPUT GUARD: Response attempted to echo protected system instructions.]"

    return {
        "safe_response": safe_text,
        "canary_leaked": canary_leaked,
        "output_blocked": "System Prompt Echo" in findings or canary_leaked,
        "findings": findings,
    }