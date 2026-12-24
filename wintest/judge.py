"""Run Host-Watch on the two recordings and write a short summary."""
import collections
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from hostwatch import detect  # noqa: E402

quiet = detect.run_paths(["quiet.jsonl"])
attack = detect.run_paths(["drills.jsonl"])
drills = json.load(open("drills.json"))


def loud(res):
    return [f for f in res["findings"] if f["severity"] != "low"]


out = ["## Host-Watch on a real Windows machine", "",
       f"Normal activity: {quiet['events']} events, {len(loud(quiet))} alerts (false alarms)", ""]
for title, n in collections.Counter(f["title"] for f in loud(quiet)).most_common():
    out.append(f"- false alarm x{n}: {title}")
out += ["", f"Drills: {attack['events']} events, {len(loud(attack))} alerts", "",
        "| Drill | Ran | Expected | Result |", "|---|---|---|---|"]
for d in drills:
    if d["technique"]:
        hit = any(f["technique"] == d["technique"] for f in loud(attack))
        result, expect = "caught" if hit else "MISSED", "catch"
    else:
        hit = any("w.exe" in f["evidence"].lower() for f in loud(attack))
        result, expect = "caught" if hit else "missed", "known blind spot"
    out.append(f"| {d['name']} | {'yes' if d['exit'] == 0 else 'exit ' + str(d['exit'])} | {expect} | {result} |")
out += ["", "All drill alerts:", ""] + [f"- [{f['severity']}] {f['title']} ({f['technique']}) x{f['count']}" for f in loud(attack)]
text = "\n".join(out) + "\n"
print(text)
with open(os.environ.get("GITHUB_STEP_SUMMARY", "summary.md"), "a", encoding="utf-8") as fh:
    fh.write(text)
