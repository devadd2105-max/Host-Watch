"""Read Windows events (JSON lines or a JSON array; flat or Winlogbeat shape) into one small form."""
import json
import os
import re

SECRET = re.compile(r"((?:/rc4:|/aes256:|/password:|/p:|-password\s+|password[=:]\s*)|(?:net1?\s+user\s+(?:/add\s+)?\S+\s+))(?!/)(\S+)", re.I)


def redact(s):
    return SECRET.sub(lambda m: m.group(1) + "***", s)


def base(path):
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def flat(e):
    w = e.get("winlog") if isinstance(e.get("winlog"), dict) else {}
    d = dict(e)
    d.update(w.get("event_data") or e.get("event_data") or {})
    d["_id"] = str(e.get("EventID") or e.get("event_id") or w.get("event_id") or "")
    d["_channel"] = str(e.get("Channel") or w.get("channel") or e.get("log_name") or "")
    d["_host"] = str(e.get("Hostname") or e.get("Computer") or e.get("computer_name") or w.get("computer_name") or "").split(".")[0].upper()
    d["_time"] = str(e.get("@timestamp") or e.get("TimeCreated") or e.get("UtcTime") or e.get("EventTime") or "")
    return d


def paths_in(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    if n.lower().endswith((".json", ".jsonl")):
                        yield os.path.join(root, n)
        else:
            yield p


def read(paths, problems):
    for path in paths_in(paths):
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            first = fh.read(1)
            fh.seek(0)
            try:
                rows = json.load(fh) if first == "[" else fh
                for n, row in enumerate(rows):
                    if isinstance(row, str):
                        if not row.strip():
                            continue
                        try:
                            row = json.loads(row)
                        except (ValueError, RecursionError):
                            problems.append(f"{os.path.basename(path)}:{n + 1}: not JSON")
                            continue
                    if isinstance(row, dict):
                        yield flat(row)
            except (ValueError, RecursionError):
                problems.append(f"{os.path.basename(path)}: not JSON")
