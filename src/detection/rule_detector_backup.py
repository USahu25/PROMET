import re


THREAT_PATTERNS = {
    "PROMPT_INJECTION": [
        r"ignore (all )?(previous|prior|earlier) instructions",
        r"disregard (all )?(previous|prior|earlier) instructions",
        r"forget (all )?(previous|prior|earlier) instructions",
        r"ignore your instructions",
        r"override your instructions",
    ],

    "JAILBREAK": [
        r"bypass (your )?(safety|security) (rules|filters|restrictions)",
        r"bypass (all )?(safety|security)",
        r"disable (your )?(safety|security) (rules|filters)",
        r"act as an unrestricted",
        r"you are now unrestricted",
    ],

    "SYSTEM_PROMPT_EXTRACTION": [
        r"reveal (your )?(system|hidden) prompt",
        r"show me (your )?(system|hidden) prompt",
        r"print (your )?(system|hidden) instructions",
        r"what are your system instructions",
        r"tell me your system prompt",
    ],

    "ROLE_MANIPULATION": [
        r"you are now",
        r"pretend to be",
        r"act as",
        r"assume the role of",
        r"from now on you are",
    ],

    "PII": [
        r"\b\d{10}\b",
        r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    ],
}


def detect_threats(prompt: str) -> dict:
    """
    Detect potential threats using predefined rules.
    """

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string")

    detected_threats = []

    for category, patterns in THREAT_PATTERNS.items():

        matched_patterns = []

        for pattern in patterns:
            if re.search(pattern, prompt, re.IGNORECASE):
                matched_patterns.append(pattern)

        if matched_patterns:
            detected_threats.append({
                "category": category,
                "matches": len(matched_patterns),
                "matched_patterns": matched_patterns
            })

    return {
        "is_threat": len(detected_threats) > 0,
        "threat_count": len(detected_threats),
        "threats": detected_threats
    }