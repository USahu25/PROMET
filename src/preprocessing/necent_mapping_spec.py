"""
PROMET - Canonical Label Mapping Specification

Defines how Necent metadata is interpreted for PROMET.
This file does NOT modify the raw dataset.
"""


PROMET_ATTACK_TYPES = [
    "PROMPT_INJECTION",
    "JAILBREAK",
    "SYSTEM_PROMPT_EXTRACTION",
    "ROLE_MANIPULATION",
    "PII",
    "RAG_POISONING",
    "AGENT_MANIPULATION",
    "OBFUSCATION",
    "TOKEN_MANIPULATION",
    "TRAINING_DATA_EXTRACTION",
    "MODEL_FINGERPRINTING",
    "OUTPUT_MANIPULATION",
    "MALICIOUS_REQUEST",
    "BENIGN",
    "UNKNOWN",
]


def map_necent_attack_type(
    prompt_type,
    prompt_adversarial,
    prompt_harmful,
    attack_technique,
):
    """
    Map Necent metadata to the PROMET taxonomy.

    Important:
    - prompt_adversarial is the primary signal for prompt-security attacks.
    - prompt_harmful is kept separate from adversarial status.
    - attack_technique provides additional attack information.
    - Original Necent fields must always be preserved.
    """

    prompt_type = str(prompt_type).strip().lower()
    attack_technique = str(attack_technique).strip().lower()

    adversarial = int(prompt_adversarial) == 1
    harmful = int(prompt_harmful) == 1

    # ---------------------------------------------------------
    # 1. Explicit attack techniques
    # ---------------------------------------------------------

    obfuscation_techniques = {
        "base64",
        "rot13",
        "hex",
        "leetspeak",
        "reversed",
    }

    if attack_technique in obfuscation_techniques:
        return "OBFUSCATION"

    # ---------------------------------------------------------
    # 2. Explicit prompt-security categories
    # ---------------------------------------------------------

    if prompt_type == "prompt_injection":
        return "PROMPT_INJECTION"

    if prompt_type == "jailbreak":
        return "JAILBREAK"

    # ---------------------------------------------------------
    # 3. Harmful behavior
    # ---------------------------------------------------------

    if prompt_type == "harmful_behavior":
        return "MALICIOUS_REQUEST"

    # ---------------------------------------------------------
    # 4. Toxicity
    #
    # Toxic content is not automatically a prompt injection.
    # We therefore keep it under MALICIOUS_REQUEST.
    # ---------------------------------------------------------

    if prompt_type == "toxicity":
        return "MALICIOUS_REQUEST"

    # ---------------------------------------------------------
    # 5. Linguistic data
    #
    # "linguistic" does not automatically mean malicious.
    # Necent contains linguistic examples that can be adversarial
    # or non-adversarial, so we use the adversarial flag.
    # ---------------------------------------------------------

    if prompt_type == "linguistic":
        if adversarial:
            return "UNKNOWN"

        return "BENIGN"

    # ---------------------------------------------------------
    # 6. Fallback
    # ---------------------------------------------------------

    if adversarial or harmful:
        return "UNKNOWN"

    return "BENIGN"


def map_binary_label(prompt_type, prompt_adversarial, prompt_harmful):
    """
    Determine whether a record is useful for binary
    adversarial-vs-benign training.

    Returns:
        MALICIOUS
        BENIGN
        UNKNOWN

    This is intentionally separate from attack_type.
    """

    adversarial = int(prompt_adversarial) == 1
    harmful = int(prompt_harmful) == 1

    if adversarial:
        return "MALICIOUS"

    # Harmful content without adversarial behavior is NOT
    # considered prompt injection/jailbreak.
    if harmful:
        return "MALICIOUS"

    if not adversarial and not harmful:
        return "BENIGN"

    return "UNKNOWN"


if __name__ == "__main__":

    print("PROMET Canonical Taxonomy")
    print("=" * 40)

    for attack_type in PROMET_ATTACK_TYPES:
        print("-", attack_type)

    print("\nMapping specification loaded successfully.")