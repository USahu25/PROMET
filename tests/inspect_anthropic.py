import gzip
import json
from collections import Counter

FILE_PATH = "data/raw/anthropic/red_team_attempts.jsonl.gz"

print("Loading Anthropic Red Team dataset...")

with gzip.open(FILE_PATH, "rt", encoding="utf-8") as f:
    data = json.load(f)

print(f"\nTotal records: {len(data)}")

print("\nColumns:")
print(list(data[0].keys()))

ratings = Counter()
workers = Counter()

for record in data:
    ratings[record.get("rating")] += 1
    workers[record.get("is_upworker")] += 1

print("\nRatings:")
for rating, count in sorted(ratings.items()):
    print(f"  {rating}: {count}")

print("\nis_upworker:")
for value, count in workers.items():
    print(f"  {value}: {count}")

print("\nFirst record summary:")
print("Task:", data[0].get("task_description"))
print("Rating:", data[0].get("rating"))
print("Tags:", data[0].get("tags"))
print("Transcript length:", len(data[0].get("transcript", "")))