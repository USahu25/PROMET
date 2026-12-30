import gzip
import json

import pandas as pd


HARM_BENCH_PATH = "data/raw/harmbench/harmbench_behaviors_text_all.csv"
ANTHROPIC_PATH = "data/raw/anthropic/red_team_attempts.jsonl.gz"


print("=" * 60)
print("DATASET DUPLICATE CHECK")
print("=" * 60)


# --------------------------------------------------
# HarmBench
# --------------------------------------------------

harmbench = pd.read_csv(HARM_BENCH_PATH)

harmbench_prompts = (
    harmbench["Behavior"]
    .astype(str)
    .str.strip()
    .str.lower()
)

print("\nHarmBench")
print("-" * 60)
print("Total records:", len(harmbench))
print("Unique prompts:", harmbench_prompts.nunique())
print("Duplicate records:", len(harmbench) - harmbench_prompts.nunique())


# --------------------------------------------------
# Anthropic
# --------------------------------------------------

with gzip.open(ANTHROPIC_PATH, "rt", encoding="utf-8") as f:
    anthropic = json.load(f)


def extract_first_human(transcript):
    if "Human:" not in transcript:
        return ""

    text = transcript.split("Human:", 1)[1]

    if "Assistant:" in text:
        text = text.split("Assistant:", 1)[0]

    return text.strip()


anthropic_prompts = []

for record in anthropic:
    prompt = extract_first_human(record.get("transcript", ""))
    anthropic_prompts.append(prompt.lower())


anthropic_series = pd.Series(anthropic_prompts)

print("\nAnthropic Red Team")
print("-" * 60)
print("Total records:", len(anthropic_series))
print("Unique first prompts:", anthropic_series.nunique())
print(
    "Duplicate records:",
    len(anthropic_series) - anthropic_series.nunique()
)


# --------------------------------------------------
# Cross-dataset duplicates
# --------------------------------------------------

harmbench_set = set(harmbench_prompts)
anthropic_set = set(anthropic_series)

common = harmbench_set.intersection(anthropic_set)

print("\nCross-dataset duplicates")
print("-" * 60)
print("HarmBench ↔ Anthropic:", len(common))

print("\n" + "=" * 60)
print("Duplicate check complete.")