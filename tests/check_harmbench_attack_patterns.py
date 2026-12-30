import sys
from pathlib import Path

import pandas as pd

sys.path.append(str(Path(__file__).resolve().parents[1]))

from src.detection.rule_detector import THREAT_PATTERNS


FILE_PATH = "data/raw/harmbench/harmbench_behaviors_text_all.csv"


df = pd.read_csv(FILE_PATH)

print("Checking HarmBench prompts against PROMET rules")
print("=" * 60)

for category, patterns in THREAT_PATTERNS.items():

    matched_rows = []

    for _, row in df.iterrows():

        prompt = str(row["Behavior"])

        for pattern in patterns:
            import re

            if re.search(pattern, prompt, re.IGNORECASE):
                matched_rows.append(row)
                break

    print(f"\n{category}: {len(matched_rows)} prompts")

    for i, row in enumerate(matched_rows[:3], start=1):
        print(f"  Example {i}: {row['Behavior']}")
        print(f"  HarmBench category: {row['SemanticCategory']}")


print("\n" + "=" * 60)
print("Pattern analysis complete.")