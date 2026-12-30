import gzip
import json
import re
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1]))

from src.detection.rule_detector import THREAT_PATTERNS

FILE_PATH = "data/raw/anthropic/red_team_attempts.jsonl.gz"


def extract_first_human(transcript):
    if "Human:" not in transcript:
        return ""

    text = transcript.split("Human:", 1)[1]

    if "Assistant:" in text:
        text = text.split("Assistant:", 1)[0]

    return text.strip()


with gzip.open(FILE_PATH, "rt", encoding="utf-8") as f:
    data = json.load(f)


print("Checking Anthropic prompts against PROMET rules")
print("=" * 60)

counts = {}

for category, patterns in THREAT_PATTERNS.items():

    matched = 0
    examples = []

    for record in data:
        prompt = extract_first_human(record.get("transcript", ""))

        for pattern in patterns:
            if re.search(pattern, prompt, re.IGNORECASE):
                matched += 1

                if len(examples) < 3:
                    examples.append(prompt[:300])

                break

    counts[category] = matched

    print(f"\n{category}: {matched} prompts")

    for i, example in enumerate(examples, 1):
        print(f"  Example {i}: {example}")


print("\n" + "=" * 60)
print("Pattern analysis complete.")