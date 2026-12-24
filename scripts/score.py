"""Score Host-Watch on the OTRF Security-Datasets recordings.

  python3 -I scripts/score.py FOLDER [dev|held]

FOLDER holds one sub-folder per recording, named as the keys in scripts/split.json
(the path inside the dataset with / written as __, without .zip), containing its .json file.
A recording is in "dev" when the first byte of sha256(name) is even."""
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from hostwatch import detect  # noqa: E402

# the dataset's labels use older ATT&CK ids; compare by parent technique
OLD = {"T1685": "T1562", "T1685.001": "T1562", "T1685.005": "T1070", "T1686.003": "T1562"}


def main(folder, split):
    rec = json.load(open(os.path.join(HERE, "split.json")))
    c = collections.Counter()
    for key, info in rec.items():
        path = os.path.join(folder, key)
        if info["split"] != split or not os.path.isdir(path):
            continue
        found = [f for f in detect.run_paths([path])["findings"] if f["severity"] != "low"]
        rest = [f for f in found if f["title"] != "An event log was cleared"]
        want = {t.split(".")[0] for t in info["tech"]}
        c["recordings"] += 1
        c["labelled"] += bool(want)
        c["alerted"] += bool(found)
        c["alerted, ignoring log-clear"] += bool(rest)
        c["right technique"] += bool(want & {OLD.get(f["technique"], f["technique"]).split(".")[0] for f in found})
    print(dict(c))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "held")
