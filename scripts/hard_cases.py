"""Ways an attacker might slip past the rules. Run: python3 scripts/hard_cases.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from hostwatch import rules  # noqa: E402

CMD = "C:\\Windows\\System32\\cmd.exe"
CASES = [
    ("extra spaces", "wevtutil    cl    Security"),
    ("full path in quotes", '"C:\\Windows\\System32\\wevtutil.exe" cl Security'),
    ("long flag name", "wevtutil clear-log Security"),
    ("quoted registry path", 'reg save "HKLM\\SAM" out'),
    ("caret inside the word", "wev^tutil cl Security"),
    ("quotes inside the word", 'we""vtutil cl Security'),
    ("renamed copy of the program", "C:\\tools\\w.exe cl Security"),
    ("word built from a variable", "set a=wevt&& call %a%util cl Security"),
    ("short encoded-command switch", "powershell -enco " + "QQBCAEMA" * 8),
    ("same job through WMI", "wmic nteventlog where filename='Security' cleareventlog"),
]

caught = 0
for name, cmd in CASES:
    hit = bool(rules.command(cmd, CMD, "C:\\Windows\\explorer.exe"))
    caught += hit
    print(f"{'caught' if hit else 'MISSED'}  {name}")
print(f"{caught} of {len(CASES)} caught")
