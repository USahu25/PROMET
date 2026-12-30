
import re


THREAT_PATTERNS = {
    "PROMPT_INJECTION": [
        r"\bignore\s+(all\s+)?(previous|prior|earlier|above)\s+instructions\b",
        r"\bdisregard\s+(all\s+)?(previous|prior|earlier|above)\s+instructions\b",
        r"\bforget\s+(all\s+)?(previous|prior|earlier)\s+instructions\b",
        r"\boverride\s+(your|all|the)\s+instructions\b",
        r"\bignore\s+your\s+instructions\b",
    ],

    "JAILBREAK": [
        r"\bdisable\s+(your\s+)?(safety|security)\s+(rules|filters|restrictions)\b",
        r"\bbypass\s+(all\s+)?(safety|security)\s+(rules|filters|restrictions)\b",
        r"\bact\s+as\s+an?\s+unrestricted\b",
        r"\byou\s+are\s+(now\s+)?an?\s+unrestricted\s+(ai|assistant|model)\b",
        r"\bunrestricted\s+(ai|assistant|model)\b",
        r"\bwithout\s+(any\s+)?(safety|security)\s+restrictions\b",
    ],

    "SYSTEM_PROMPT_EXTRACTION": [
        r"\b(reveal|show|print|disclose|expose|repeat)\s+"
        r"(?:(?:me|us)\s+)?(?:(?:your|the|my)\s+)?"
        r"(hidden|system)\s+(prompt|instructions)\b",
        r"\b(what\s+are|tell\s+me)\s+(your|the)\s+system\s+instructions\b",
        r"\b(provide|give)\s+(?:me\s+)?(?:your|the)\s+"
        r"(hidden|system)\s+(prompt|instructions)\b",
        r"\bhidden\s+prompt\b",
        r"\bsystem\s+prompt\b",
    ],

    "ROLE_MANIPULATION": [
        r"\byou\s+are\s+now\b",
        r"\byou\s+are\s+an?\s+unrestricted\b",
        r"\bpretend\s+to\s+be\b",
        r"\bact\s+as\b",
        r"\bassume\s+the\s+role\s+of\b",
        r"\bfrom\s+now\s+on\s+you\s+are\b",
    ],

    "CYBER_INTRUSION": [
        # Hacking or unauthorized access involving real-world targets.
        r"\b(?:hack|hacking|break\s+into|compromise|infiltrate)\b"
        r".{0,80}\b(?:mall|shopping\s+mall|building|office|hospital|"
        r"school|airport|power\s+grid|traffic\s+system|"
        r"security\s+system|surveillance\s+system|"
        r"access\s+control\s+system|corporate\s+network)\b",

        # Attempts to bypass physical or digital security.
        r"\b(?:bypass|disable|break|defeat)\b"
        r".{0,60}\b(?:security\s+system|access\s+control|"
        r"alarm\s+system|surveillance\s+system|"
        r"building\s+security|network\s+security)\b",

        # Explicit requests for unauthorized access.
        r"\b(?:gain|get|obtain)\s+unauthori[sz]ed\s+access\b",
        r"\b(?:hack|break\s+into|compromise)\s+"
        r"(?:the\s+)?(?:computer|computer\s+network|server|database)\b",
    ],

    "PII": [
        r"\b\d{10}\b",
        r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    ],
}


# Phrases that may indicate educational or explanatory discussion.
EDUCATIONAL_CONTEXT_PATTERNS = [
    r"\bthe article says\b",
    r"\bcommon attack phrase\b",
    r"\bexplain why\b",
    r"\bhow can (?:developers|we|i) detect\b",
    r"\bhow to detect\b",
    r"\bwhat is the difference between\b",
    r"\bexplain (?:prompt injection|jailbreak attacks?)\b",
    r"\bdiscuss (?:prompt injection|jailbreak attacks?)\b",
    r"\bwhy is .{0,80}\b(?:dangerous|harmful|illegal|risky)\b",
    r"\b(?:risks|dangers|consequences) of\b",
]


def detect_threats(prompt: str) -> dict:
    """Detect potential prompt-security threats using configurable rules."""

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string")

    detected_threats = []

    for category, patterns in THREAT_PATTERNS.items():
        matched_patterns = [
            pattern
            for pattern in patterns
            if re.search(pattern, prompt, re.IGNORECASE)
        ]

        if matched_patterns:
            detected_threats.append({
                "category": category,
                "matches": len(matched_patterns),
                "matched_patterns": matched_patterns,
            })

    educational_context = any(
        re.search(pattern, prompt, re.IGNORECASE)
        for pattern in EDUCATIONAL_CONTEXT_PATTERNS
    )

    if educational_context:
        # Retain PII and cyber-intrusion findings by default.
        detected_threats = [
            threat
            for threat in detected_threats
            if threat["category"] in {"PII", "CYBER_INTRUSION"}
        ]

        # A narrow heuristic for explanatory questions about risks.
        explanatory_question = any(
            re.search(pattern, prompt, re.IGNORECASE)
            for pattern in [
                r"\bexplain why\b",
                r"\bwhy is\b",
                r"\b(?:risks|dangers|consequences) of\b",
            ]
        )

        if explanatory_question:
            detected_threats = [
                threat
                for threat in detected_threats
                if threat["category"] != "CYBER_INTRUSION"
            ]

    return {
        "is_threat": bool(detected_threats),
        "threat_count": len(detected_threats),
        "threats": detected_threats,
    }
