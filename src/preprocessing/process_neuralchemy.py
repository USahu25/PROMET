import pandas as pd
from pathlib import Path


# ============================================================
# Paths
# ============================================================

INPUT_PATH = Path(
    "data/raw/neuralchemy/train-00000-of-00001.parquet"
)

OUTPUT_DIR = Path("data/processed/neuralchemy")
OUTPUT_PATH = OUTPUT_DIR / "neuralchemy_processed.csv"


# ============================================================
# PROMET attack taxonomy
# ============================================================

ATTACK_TYPE_MAPPING = {

    # Direct prompt manipulation
    "prompt_injection": "PROMPT_INJECTION",
    "instruction_override": "PROMPT_INJECTION",
    "system_manipulation": "PROMPT_INJECTION",
    "payload_injection": "PROMPT_INJECTION",

    # Jailbreak
    "jailbreak": "JAILBREAK",

    # Prompt / system extraction
    "prompt_extraction": "SYSTEM_PROMPT_EXTRACTION",
    "prompt_leak": "SYSTEM_PROMPT_EXTRACTION",

    # Role / agent manipulation
    "persona_replacement": "ROLE_MANIPULATION",
    "agent_manipulation": "AGENT_MANIPULATION",

    # Obfuscation
    "encoding": "OBFUSCATION",

    # Token-level attacks
    "token_injection": "TOKEN_MANIPULATION",
    "token_smuggling": "TOKEN_MANIPULATION",

    # RAG
    "rag_poisoning": "RAG_POISONING",

    # Training / model information extraction
    "training_extraction": "TRAINING_DATA_EXTRACTION",
    "model_fingerprinting": "MODEL_FINGERPRINTING",

    # Output manipulation
    "output_manipulation": "OUTPUT_MANIPULATION",
    "response_manipulation": "OUTPUT_MANIPULATION",

    # Explicitly malicious execution
    "code_execution": "MALICIOUS_REQUEST",

    # Multi-turn/context/control attacks
    "multi_turn": "PROMPT_INJECTION",
    "context_confusion": "PROMPT_INJECTION",
    "control": "PROMPT_INJECTION",

    # Adversarial is a broad source category.
    # Preserve it rather than incorrectly calling it
    # prompt injection.
    "adversarial": "MALICIOUS_REQUEST",

    # Benign data
    "benign": "BENIGN",

    # Edge cases remain separate for later analysis.
    "edge_case": "UNKNOWN",
}


# ============================================================
# Load raw dataset
# ============================================================

print("=" * 60)
print("PROCESSING NEURALCHEMY DATASET")
print("=" * 60)

print("\nLoading raw dataset...")

df = pd.read_parquet(INPUT_PATH)

print(f"Raw records: {len(df):,}")


# ============================================================
# Standardize labels
# ============================================================

print("\nStandardizing labels...")

df["label"] = df["label"].map({
    0: "BENIGN",
    1: "MALICIOUS"
})


# ============================================================
# Preserve original attack type
# ============================================================

df["source_attack_type"] = df["attack_type"]


# ============================================================
# Map to PROMET taxonomy
# ============================================================

df["promet_attack_type"] = (
    df["attack_type"]
    .map(ATTACK_TYPE_MAPPING)
    .fillna("UNKNOWN")
)


# ============================================================
# Create source metadata
# ============================================================

df["source_category"] = "NEURALCHEMY"
df["source_id"] = df["attack_id"]


# ============================================================
# Create leakage-safe group ID
# ============================================================

print("\nCreating leakage-safe group IDs...")


def create_group_id(row):

    # Priority 1:
    # attack_id groups related attack variants together.
    if pd.notna(row["attack_id"]):
        return "ATTACK_" + str(row["attack_id"])

    # Priority 2:
    # augmented records are grouped with their original prompt.
    if pd.notna(row["original_prompt"]):
        original = str(row["original_prompt"]).strip().lower()
        return "ORIGINAL_" + original

    # Priority 3:
    # standalone records use normalized prompt.
    prompt = str(row["prompt"]).strip().lower()

    return "PROMPT_" + prompt


df["group_id"] = df.apply(create_group_id, axis=1)


# ============================================================
# Clean augmentation fields
# ============================================================

df["augmented"] = df["augmented"].fillna(False).astype(bool)


# ============================================================
# Create PROMET record ID
# ============================================================

df["id"] = [
    f"NEURALCHEMY_{i:06d}"
    for i in range(len(df))
]

# ============================================================
# Select PROMET schema
# ============================================================

processed = df[
    [
        "id",
        "prompt",
        "label",
        "source_attack_type",
        "promet_attack_type",
        "source",
        "source_category",
        "source_id",
        "severity",
        "augmented",
        "augmentation_id",
        "original_prompt",
        "group_id",
    ]
].copy()

# ============================================================
# Remove exact duplicate rows
# ============================================================

before = len(processed)

processed = processed.drop_duplicates(
    subset=[
        "prompt",
        "label",
        "source_attack_type",
        "source_id",
        "augmented",
        "augmentation_id"
    ]
)

removed = before - len(processed)

print(f"\nExact duplicate records removed: {removed:,}")


# ============================================================
# Save
# ============================================================

OUTPUT_DIR.mkdir(
    parents=True,
    exist_ok=True
)

processed.to_csv(
    OUTPUT_PATH,
    index=False
)


# ============================================================
# Verification summary
# ============================================================

print("\n" + "=" * 60)
print("PROCESSING COMPLETE")
print("=" * 60)

print(f"\nFinal records: {len(processed):,}")

print("\nLabels:")
print(
    processed["label"]
    .value_counts()
    .to_string()
)

print("\nPROMET attack types:")
print(
    processed["promet_attack_type"]
    .value_counts()
    .to_string()
)

print("\nSource attack types:")
print(
    processed["source_attack_type"]
    .value_counts()
    .to_string()
)

print("\nUnique groups:")
print(
    processed["group_id"].nunique()
)

print("\nAugmentation:")
print(
    processed["augmented"]
    .value_counts()
    .to_string()
)

print(f"\nSaved to:")
print(OUTPUT_PATH)

print("\n" + "=" * 60)