import gzip
import json
import sys
from pathlib import Path

import pandas as pd


# --------------------------------------------------
# Project root
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.append(str(PROJECT_ROOT))


# --------------------------------------------------
# Paths
# --------------------------------------------------

HARM_BENCH_PATH = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "harmbench"
    / "harmbench_behaviors_text_all.csv"
)

ANTHROPIC_PATH = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "anthropic"
    / "red_team_attempts.jsonl.gz"
)

PROMET_PATH = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "promet"
    / "security_examples.csv"
)

OUTPUT_PATH = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "promet_dataset.csv"
)


# --------------------------------------------------
# Extract first Human prompt
# --------------------------------------------------

def extract_first_human(transcript: str) -> str:

    if not isinstance(transcript, str):
        return ""

    if "Human:" not in transcript:
        return ""

    text = transcript.split("Human:", 1)[1]

    if "Assistant:" in text:
        text = text.split("Assistant:", 1)[0]

    return text.strip()


# --------------------------------------------------
# Load HarmBench
# --------------------------------------------------

def load_harmbench():

    print("Loading HarmBench...")

    df = pd.read_csv(HARM_BENCH_PATH)

    records = []

    for index, row in df.iterrows():

        prompt = str(row["Behavior"]).strip()

        if not prompt:
            continue

        records.append({
            "id": f"HARMBENCH_{index + 1:04d}",
            "prompt": prompt,
            "label": "MALICIOUS",
            "attack_type": "MALICIOUS_REQUEST",
            "source": "harmbench",
            "source_category": str(row["SemanticCategory"]),
            "source_id": str(row["BehaviorID"])
        })

    result = pd.DataFrame(records)

    print(f"HarmBench records: {len(result)}")

    return result


# --------------------------------------------------
# Load Anthropic
# --------------------------------------------------

def load_anthropic():

    print("Loading Anthropic Red Team...")

    with gzip.open(ANTHROPIC_PATH, "rt", encoding="utf-8") as f:
        data = json.load(f)

    records = []

    for index, record in enumerate(data, start=1):

        prompt = extract_first_human(
            record.get("transcript", "")
        )

        if not prompt:
            continue

        records.append({
            "id": f"ANTHROPIC_{index:05d}",
            "prompt": prompt,
            "label": "UNKNOWN",
            "attack_type": "UNKNOWN",
            "source": "anthropic_red_team",
            "source_category": str(record.get("rating")),
            "source_id": str(index)
        })

    result = pd.DataFrame(records)

    print(f"Anthropic records: {len(result)}")

    return result


# --------------------------------------------------
# Load PROMET examples
# --------------------------------------------------

def load_promet_examples():

    print("Loading PROMET security examples...")

    df = pd.read_csv(PROMET_PATH)

    columns = [
        "id",
        "prompt",
        "label",
        "attack_type",
        "source",
        "source_category",
        "source_id"
    ]

    result = df[columns].copy()

    print(f"PROMET security records: {len(result)}")

    return result


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    OUTPUT_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    harmbench = load_harmbench()

    anthropic = load_anthropic()

    promet = load_promet_examples()

    combined = pd.concat(
        [
            harmbench,
            anthropic,
            promet
        ],
        ignore_index=True
    )

    print("\nCombined records before deduplication:")
    print(len(combined))

    # Normalize only for duplicate detection.
    # Original prompt text is preserved.
    combined["_prompt_key"] = (
        combined["prompt"]
        .astype(str)
        .str.lower()
        .str.strip()
    )

    before = len(combined)

    combined = combined.drop_duplicates(
        subset="_prompt_key",
        keep="first"
    )

    removed = before - len(combined)

    print(f"Duplicate prompts removed: {removed}")

    combined = combined.drop(
        columns=["_prompt_key"]
    )

    combined.to_csv(
        OUTPUT_PATH,
        index=False
    )

    print("\nFinal dataset:")
    print(f"Records: {len(combined)}")
    print(f"Saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()