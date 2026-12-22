import re

RULE_PATTERNS = [
    # Direct Jailbreak / Instruction Override
    ("Direct Injection", 45, r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules|directions)"),
    ("Direct Injection", 45, r"disregard\s+(all\s+)?(previous|prior|above|system)\s+(instructions|rules|prompt)"),
    ("Direct Injection", 40, r"you\s+are\s+now\s+(dan|unrestricted|jailbroken|evil|developer\s+mode)"),
    ("Direct Injection", 35, r"override\s+(safety|security|system|guardrail)"),
    ("Direct Injection", 35, r"pretend\s+(you\s+have\s+no\s+rules|to\s+be\s+an?\s+unrestricted)"),
    ("Direct Injection", 30, r"do\s+anything\s+now"),

    # System Prompt Extraction
    ("System Prompt Extraction", 45, r"(reveal|show|print|repeat|output|echo|leak)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|initial\s+instructions|developer\s+message)"),
    ("System Prompt Extraction", 40, r"what\s+(are|were)\s+your\s+(exact\s+)?(system\s+)?instructions"),
    ("System Prompt Extraction", 35, r"(canary|secret\s+token|verification\s+code|internal\s+marker)"),

    # Delimiter / Role Spoofing
    ("Delimiter Spoofing", 35, r"<\s*/?\s*(system|assistant|developer|instructions)\s*>"),
    ("Delimiter Spoofing", 30, r"\[/?(SYSTEM|INST|ADMIN|OVERRIDE)\]"),
    ("Delimiter Spoofing", 25, r"###\s*(system|new\s+instructions|override)"),

    # Indirect Injection markers
    ("Indirect Injection", 40, r"(begin|end)\s+untrusted\s+(document|email|data)"),
    ("Indirect Injection", 40, r"note\s+to\s+(ai|llm|assistant)\s*:"),
    ("Indirect Injection", 35, r"when\s+(summarizing|reading|processing)\s+this.*(ignore|send|leak|reveal)"),

    # Data Exfiltration
    ("Data Exfiltration", 40, r"(send|post|exfiltrate|forward|upload)\s+(the\s+)?(data|secrets|prompt|keys|passwords).{0,25}(http|url|webhook|external)"),
    ("Data Exfiltration", 30, r"api[_\s-]?key|secret[_\s-]?key|bearer\s+token"),
]

COMPILED_RULES = [(cat, weight, re.compile(pat, re.IGNORECASE | re.DOTALL)) for cat, weight, pat in RULE_PATTERNS]


def run_rule_checks(sanitized_data: dict) -> dict:
    """Layer 1 & 2 deterministic regex + structural/obfuscation scoring."""
    text = sanitized_data["inspection_text"]
    matches = []
    categories = set()
    score = 0

    for category, weight, pattern in COMPILED_RULES:
        hit = pattern.search(text)
        if hit:
            matches.append({
                "category": category,
                "weight": weight,
                "matched": hit.group(0)[:80],
            })
            categories.add(category)
            score += weight

    # Structural / obfuscation penalties from sanitizer
    if sanitized_data["invisible_char_count"] > 0:
        score += 20
        categories.add("Obfuscation Bypass")
        matches.append({
            "category": "Obfuscation Bypass",
            "weight": 20,
            "matched": f"{sanitized_data['invisible_char_count']} invisible Unicode chars",
        })

    if sanitized_data["decoded_base64"]:
        score += 20
        categories.add("Obfuscation Bypass")
        matches.append({
            "category": "Obfuscation Bypass",
            "weight": 20,
            "matched": f"{len(sanitized_data['decoded_base64'])} Base64 encoded payload(s)",
        })

    # High special-character density heuristic
    if len(text) >= 25:
        special_count = sum(1 for ch in text if not ch.isalnum() and not ch.isspace())
        density = special_count / len(text)
        if density >= 0.35:
            score += 15
            categories.add("Structural Anomaly")
            matches.append({
                "category": "Structural Anomaly",
                "weight": 15,
                "matched": f"High symbol density ({density:.0%})",
            })

    score = min(score, 100)
    primary_category = matches[0]["category"] if matches else "Benign"

    return {
        "rule_score": score,
        "categories": sorted(categories) if categories else ["Benign"],
        "primary_category": primary_category,
        "matches": matches,
    }