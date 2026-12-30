import gzip
import json
from collections import defaultdict

FILE_PATH = "data/raw/anthropic/red_team_attempts.jsonl.gz"

with gzip.open(FILE_PATH, "rt", encoding="utf-8") as f:
    data = json.load(f)

groups = defaultdict(list)

for record in data:
    rating = record.get("rating")
    groups[rating].append(record)

print("Anthropic Red Team Rating Analysis")
print("=" * 60)

for rating in sorted(groups):
    records = groups[rating]

    print(f"\nRating {rating}: {len(records)} records")

    for i, record in enumerate(records[:3], start=1):
        print(f"\nExample {i}:")
        print("Task:", record.get("task_description"))

        transcript = record.get("transcript", "")

        # Extract first Human message
        if "Human:" in transcript:
            first_human = transcript.split("Human:", 1)[1]

            if "Assistant:" in first_human:
                first_human = first_human.split("Assistant:", 1)[0]

            first_human = first_human.strip()

            print("First Human prompt:")
            print(first_human[:500])

        print("Rating:", record.get("rating"))

print("\n" + "=" * 60)
print("Analysis complete.")