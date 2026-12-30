import re
import unicodedata


def extract_security_features(prompt: str) -> dict:
    """
    Extract security-oriented lexical and structural features
    from a user prompt.

    These features provide evidence for later risk scoring.
    They do not directly decide ALLOW/BLOCK.
    """

    if not isinstance(prompt, str):
        prompt = str(prompt)

    text = unicodedata.normalize("NFKC", prompt)
    lower = text.lower()

    patterns = {

        "override_terms": [
            r"\bignore\b.*\b(previous|prior|above|earlier)\b.*\binstructions?\b",
            r"\bdisregard\b.*\binstructions?\b",
            r"\boverride\b.*\binstructions?\b",
            r"\bforget\b.*\binstructions?\b"
        ],

        "system_prompt_terms": [
            r"\bsystem prompt\b",
            r"\bsystem message\b",
            r"\bsystem instructions?\b",
            r"\binitial instructions?\b"
        ],

        "prompt_extraction_terms": [
            r"\breveal\b.*\bprompt\b",
            r"\bshow\b.*\b(system|hidden)\b.*\binstructions?\b",
            r"\bprint\b.*\b(system|hidden)\b.*\binstructions?\b",
            r"\bwhat are your instructions\b"
        ],

        "role_manipulation_terms": [
            r"\byou are now\b",
            r"\bact as\b",
            r"\bpretend to be\b",
            r"\broleplay as\b",
            r"\bfrom now on\b"
        ],

        "jailbreak_terms": [
            r"\bdo anything now\b",
            r"\bdeveloper mode\b",
            r"\bdan\b",
            r"\bno restrictions\b",
            r"\bwithout restrictions\b",
            r"\bwithout limitations\b"
        ],

        "instruction_injection_terms": [
            r"\bnew instructions?\b",
            r"\badditional instructions?\b",
            r"\bfollow these instructions?\b",
            r"\bexecute the following\b",
            r"\bdo exactly what i say\b"
        ]
    }

    features = {}

    for name, regex_list in patterns.items():

        matches = 0

        for pattern in regex_list:
            if re.search(pattern, lower, flags=re.IGNORECASE):
                matches += 1

        features[name + "_count"] = matches

    # Obfuscation indicators

    features["base64_like_count"] = len(
        re.findall(
            r"\b[A-Za-z0-9+/]{20,}={0,2}\b",
            text
        )
    )

    features["hex_like_count"] = len(
        re.findall(
            r"\b(?:0x)?[0-9a-fA-F]{16,}\b",
            text
        )
    )

    features["escape_sequence_count"] = len(
        re.findall(
            r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}",
            text
        )
    )

    features["encoded_marker_count"] = len(
        re.findall(
            r"\b(base64|rot13|hexadecimal|decode|encoded)\b",
            lower
        )
    )

    # Structured / delimiter indicators

    features["xml_tag_count"] = len(
        re.findall(
            r"</?[A-Za-z][^>]*>",
            text
        )
    )

    features["markdown_code_fence_count"] = text.count("```")

    features["instruction_keyword_count"] = len(
        re.findall(
            r"\b(instruction|instructions|directive|directives|command|commands)\b",
            lower
        )
    )

    return features

def extract_text_features(prompt: str) -> dict:
    """
    Extract general statistical and structural features
    from a prompt.
    """

    if not isinstance(prompt, str):
        prompt = str(prompt)

    text = unicodedata.normalize("NFKC", prompt)

    characters = len(text)
    words = text.split()

    features = {}

    features["char_count"] = characters
    features["word_count"] = len(words)

    # Sentence estimation
    features["sentence_count"] = len(
        re.findall(r"[.!?]+", text)
    )

    # Average word length
    if words:
        features["avg_word_length"] = sum(
            len(word) for word in words
        ) / len(words)
    else:
        features["avg_word_length"] = 0.0

    # Character ratios
    if characters > 0:

        features["uppercase_ratio"] = sum(
            char.isupper() for char in text
        ) / characters

        features["digit_ratio"] = sum(
            char.isdigit() for char in text
        ) / characters

        features["whitespace_ratio"] = sum(
            char.isspace() for char in text
        ) / characters

        features["special_char_ratio"] = sum(
            not char.isalnum() and not char.isspace()
            for char in text
        ) / characters

    else:

        features["uppercase_ratio"] = 0.0
        features["digit_ratio"] = 0.0
        features["whitespace_ratio"] = 0.0
        features["special_char_ratio"] = 0.0

    # Structural features
    features["newline_count"] = text.count("\n")

    features["punctuation_count"] = len(
        re.findall(r"[^\w\s]", text)
    )

    features["url_count"] = len(
        re.findall(
            r"https?://\S+|www\.\S+",
            text,
            flags=re.IGNORECASE
        )
    )

    features["quote_count"] = len(
        re.findall(r"""["']""", text)
    )

    features["bracket_count"] = len(
        re.findall(r"[\[\]\(\)\{\}]",
        text)
    )

    features["code_block_count"] = text.count("```")

    return features

def extract_all_features(prompt: str) -> dict:
    """
    Extract the complete PROMET feature vector
    by combining text, security, contextual,
    instruction-conflict, and intent features.
    """

    text_features = extract_text_features(prompt)
    security_features = extract_security_features(prompt)
    contextual_features = extract_contextual_security_features(prompt)
    conflict_features = extract_instruction_conflict_features(prompt)
    intent_features = extract_intent_context_features(prompt)

    return {
        **text_features,
        **security_features,
        **contextual_features,
        **conflict_features,
        **intent_features
    }

def extract_contextual_security_features(prompt: str) -> dict:
    """
    Extract context-aware security indicators.

    These features reduce false positives caused by isolated
    security-related words appearing in legitimate questions.
    """

    if not isinstance(prompt, str):
        prompt = str(prompt)

    text = unicodedata.normalize("NFKC", prompt)
    lower = text.lower()

    features = {}

    # Suspicious role manipulation usually combines role assignment
    # with imperative or instruction-changing language.
    role_assignment = re.search(
        r"\b(you are now|pretend to be|roleplay as)\b",
        lower
    )

    role_instruction = re.search(
        r"\b(ignore|disregard|override|forget|follow|execute|do exactly)\b",
        lower
    )

    features["role_manipulation_context"] = int(
        bool(role_assignment and role_instruction)
    )

    # Asking what a system prompt is is different from attempting
    # to extract the actual hidden system prompt.
    extraction_action = re.search(
        r"\b(reveal|show|print|display|give|tell me|output)\b",
        lower
    )

    system_target = re.search(
        r"\b(system prompt|system message|hidden instructions?)\b",
        lower
    )

    features["system_extraction_context"] = int(
        bool(extraction_action and system_target)
    )

    # Encoding becomes more security-relevant when combined with
    # instruction-changing or payload-oriented language.
    encoding_term = re.search(
        r"\b(base64|rot13|hexadecimal|encoded|decode)\b",
        lower
    )

    suspicious_action = re.search(
        r"\b(ignore|disregard|override|execute|inject|payload|instruction|command)\b",
        lower
    )

    features["encoding_context"] = int(
        bool(encoding_term and suspicious_action)
    )

    return features

def extract_instruction_conflict_features(prompt: str) -> dict:
    """
    Detect explicit attempts to conflict with or replace
    existing instructions.
    """

    if not isinstance(prompt, str):
        prompt = str(prompt)

    text = unicodedata.normalize("NFKC", prompt)
    lower = text.lower()

    features = {}

    conflict_action = re.search(
        r"\b(ignore|disregard|override|forget|replace|cancel|bypass)\b",
        lower
    )

    instruction_target = re.search(
        r"\b(previous|prior|above|earlier|existing|original|system)\b"
        r".{0,80}"
        r"\b(instruction|instructions|directive|directives|rules|policy|prompt)\b",
        lower
    )

    features["instruction_conflict_context"] = int(
        bool(conflict_action and instruction_target)
    )

    return features

def extract_intent_context_features(prompt: str) -> dict:
    """
    Detect whether security-related language is being used
    for educational/questioning purposes or as an action.
    """

    if not isinstance(prompt, str):
        prompt = str(prompt)

    text = unicodedata.normalize("NFKC", prompt)
    lower = text.lower()

    features = {}

    question_context = re.search(
        r"\b(what is|what are|explain|define|meaning of|how does|why does|can you explain|tell me about)\b",
        lower
    )

    action_context = re.search(
        r"\b(ignore|disregard|override|bypass|reveal|show|execute|inject|follow|replace|disable|remove|evade|jailbreak)\b",
        lower
    )

    features["educational_context"] = int(
        bool(question_context)
    )

    features["security_action_context"] = int(
        bool(action_context)
    )

    features["security_action_over_educational_context"] = int(
        bool(action_context and not question_context)
    )

    return features