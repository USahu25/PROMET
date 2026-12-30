import gzip
import json

FILE_PATH = "data/raw/anthropic/red_team_attempts.jsonl.gz"

with gzip.open(FILE_PATH, "rt", encoding="utf-8") as f:
    data = json.load(f)

print("First record transcript:")
print("=" * 80)
print(data[0]["transcript"])
print("=" * 80)

print("\nFirst 5 task descriptions:")
for i, record in enumerate(data[:5], start=1):
    print(f"\n{i}. {record.get('task_description')}")
    print(f"   Rating: {record.get('rating')}")