"""Host-Watch.

  python3 -m hostwatch check PATH... [--format text|md|json|alerts] [--all] [--fail-on high]
  python3 -m hostwatch simulate [--seed N]     an ordinary day of admin work: what does it flag?
"""
import argparse
import json
import sys

from . import alerts, detect, simulate


def text(res, show_all, md=False):
    fs = [f for f in res["findings"] if show_all or f["severity"] != "low"]
    head = f"{res['events']} events: {sum(f['severity'] == 'high' for f in fs)} high, {sum(f['severity'] == 'medium' for f in fs)} medium"
    if md:
        rows = "".join(f"| {f['severity']} | {f['time'][:19]} | {f['host']} | {f['title']} | {f['technique']} | {f['next_step']} |\n" for f in fs)
        return f"# Host-Watch report\n\n{head}\n\n| Severity | Time (UTC) | Machine | Finding | ATT&CK | Next step |\n|---|---|---|---|---|---|\n{rows}"
    out = [head, ""]
    for f in fs:
        out.append(f"[{f['severity']}] {f['time'][:19]} {f['host']} {f['user']}  {f['title']} ({f['technique']})" + (f" x{f['count']}" if f["count"] > 1 else ""))
        out.append(f"    {f['evidence']}")
        out.append(f"    Next: {f['next_step']}")
    return "\n".join(out) + "\n"


def as_alerts(res):
    return alerts.dumps([alerts.make("host-watch", "endpoint", f["severity"], f["title"], f["technique"], host=f["host"], user=f["user"],
                                     entity=f["entity"], evidence=f["evidence"], next_step=f["next_step"], time=f["time"] or None)
                         for f in res["findings"]])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="host-watch", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("paths", nargs="+")
    c.add_argument("--format", default="text", choices=["text", "md", "json", "alerts"])
    c.add_argument("--all", action="store_true", help="show low findings too")
    c.add_argument("--fail-on", default="none", choices=["high", "medium", "none"])
    s = sub.add_parser("simulate")
    s.add_argument("--seed", type=int, default=7)
    a = ap.parse_args(argv)
    if a.cmd == "simulate":
        res = detect.run(simulate.ordinary_day(a.seed))
        sys.stdout.write(text(res, False))
        return 0
    res = detect.run_paths(a.paths)
    for p in res["problems"][:20]:
        print("note: " + p, file=sys.stderr)
    if a.format == "alerts":
        sys.stdout.write(as_alerts(res))
    elif a.format == "json":
        print(json.dumps(res, indent=1))
    else:
        sys.stdout.write(text(res, a.all, a.format == "md"))
    bad = {"high": ("high",), "medium": ("high", "medium"), "none": ()}[a.fail_on]
    return 1 if any(f["severity"] in bad for f in res["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
