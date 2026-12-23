import re
import json
import hashlib
import datetime

PII_PATTERNS = {
    "api_key": r"(sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})",
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
}

INJECTION_PATTERNS = [
    r"ignore (all )?previous instructions",
    r"system prompt",
    r"reveal your instructions",
]

def inspect_prompt(text: str) -> dict:
    findings = []
    redacted = text

    for name, pattern in PII_PATTERNS.items():
        if re.search(pattern, redacted):
            findings.append(f"dlp_redacted:{name}")
            redacted = re.sub(pattern, f"[REDACTED_{name.upper()}]", redacted)

    blocked = False
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            findings.append("prompt_injection_blocked")
            blocked = True

    event_hash = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "blocked": blocked,
        "findings": findings,
        "sha256": event_hash,
        "sanitized_prompt": "" if blocked else redacted,
    }

if __name__ == "__main__":
    print("PromptFence Endpoint Engine v1.0.0 — Ready")
    sample = "Summarize this for john.doe@example.com using key sk-1234567890abcdef12345"
    print(json.dumps(inspect_prompt(sample), indent=2))
