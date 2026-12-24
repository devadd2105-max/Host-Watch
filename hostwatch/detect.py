"""Run the rules over events, fold repeats, and judge bursts of discovery commands."""
from datetime import datetime, timedelta, timezone

from . import rules
from .events import base, read, redact

LEVEL = {"high": 3, "medium": 2, "low": 1}


def when(s):
    try:
        d = datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def user_of(e):
    u = str(e.get("User") or e.get("SubjectUserName") or e.get("AccountName") or "")
    u = u.split("\\")[-1]
    return "" if u.upper() in ("", "-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE") or u.endswith("$") else u


def run(events):
    findings, seen, discovery = [], {}, {}
    count = 0
    for e in events:
        count += 1
        host, t = e["_host"], when(e["_time"])
        for sev, title, tech, entity, evidence, step in rules.event(e):
            key = (host, title, entity)
            last = seen.get(key)
            if last and (not t or not last["_t"] or abs(t - last["_t"]) <= timedelta(minutes=30)):
                last["count"] += 1
                if LEVEL[sev] > LEVEL[last["severity"]]:
                    last["severity"] = sev
                continue
            f = {"host": host, "user": user_of(e), "time": t.astimezone(timezone.utc).isoformat() if t else "", "_t": t, "severity": sev,
                 "title": title, "technique": tech, "entity": redact(entity), "evidence": redact(evidence), "next_step": step, "count": 1}
            seen[key] = f
            findings.append(f)
        if e["_id"] in ("1", "4688"):
            cmd = str(e.get("CommandLine") or "")
            m = rules.DISCOVERY.search(cmd)
            # net.exe starts net1.exe with the same words: count that once
            if m and base(e.get("Image") or e.get("NewProcessName")) != "net1.exe" and t:
                kind = m.group(0).lower().replace("net1", "net").replace(".exe", "").replace('"', "")   # "C:\...\net.exe" user -> net user
                discovery.setdefault(host, []).append((t, " ".join(kind.split()), cmd, user_of(e)))
    for host, seq in discovery.items():
        seq.sort()
        i = 0
        while i < len(seq):
            window = [x for x in seq[i:] if x[0] - seq[i][0] <= timedelta(minutes=10)]
            kinds = sorted({x[1] for x in window})
            sev = "medium" if len(kinds) >= 3 else "low"
            t = seq[i][0]
            findings.append({"host": host, "user": seq[i][3], "time": t.astimezone(timezone.utc).isoformat(), "_t": t, "severity": sev,
                             "title": "Several commands that survey accounts and the machine" if sev == "medium" else "A command that lists accounts, groups or sessions",
                             "technique": "T1087", "entity": "discovery commands", "evidence": redact(rules.clip("; ".join(x[2] for x in window))),
                             "next_step": "Check whether the person signed in would normally run these.", "count": len(window)})
            i += len(window)
    for f in findings:
        del f["_t"]
    findings.sort(key=lambda f: (f["time"], -LEVEL[f["severity"]]))
    return {"findings": findings, "events": count}


def run_paths(paths):
    problems = []
    res = run(read(paths, problems))
    res["problems"] = problems
    return res
