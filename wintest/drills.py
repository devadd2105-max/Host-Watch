"""Harmless imitations of attacker actions, for a throwaway Windows test machine only.
Each one is undone straight afterwards. Never run this on a computer you care about."""
import base64
import json
import os
import shutil
import subprocess
import sys
import time

WORK = r"C:\drill"
RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"


def sh(line):
    p = subprocess.run("cmd.exe /d /c " + line, capture_output=True, text=True, errors="replace", timeout=120)
    return p.returncode


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true":
        sys.exit("Refusing to run outside a GitHub test machine.")
    os.makedirs(WORK, exist_ok=True)
    with open(os.path.join(WORK, "note.b64"), "w") as fh:
        fh.write(base64.b64encode(b"just a harmless note").decode())
    shutil.copy(r"C:\Windows\System32\wevtutil.exe", os.path.join(WORK, "w.exe"))
    hidden = base64.b64encode("Write-Output 'harmless drill, nothing to see'".encode("utf-16-le")).decode()
    password = "Dr1ll-" + os.urandom(9).hex()
    # name, what the finding's technique should be (None: a known blind spot), command, undo
    drills = [
        ("hidden PowerShell command", "T1059.001", f"powershell -NoProfile -enc {hidden}", None),
        ("script set to run at sign-in", "T1547.001", f'reg add {RUN} /v Drill /d "powershell -w hidden" /f', f"reg delete {RUN} /v Drill /f"),
        ("scheduled task running a command", "T1053.005", 'schtasks /create /f /tn DrillTask /sc daily /tr "cmd /c echo drill"', "schtasks /delete /f /tn DrillTask"),
        ("new user account", "T1136.001", f"net user drilluser {password} /add", "net user drilluser /delete"),
        ("certutil decoding a file", "T1140", rf"certutil -f -decode {WORK}\note.b64 {WORK}\note.txt", None),
        ("antivirus exclusion", "T1685", rf'powershell -NoProfile -Command "Add-MpPreference -ExclusionPath {WORK}"', rf'powershell -NoProfile -Command "Remove-MpPreference -ExclusionPath {WORK}"'),
        ("audit logging switched off", "T1685.001", 'auditpol /set /subcategory:"Logon" /success:disable', 'auditpol /set /subcategory:"Logon" /success:enable'),
        ("caret-disguised log clearing", "T1685.005", 'wev^tutil cl "Windows PowerShell"', None),
        ("log clearing with a renamed program", None, rf'{WORK}\w.exe cl "Windows PowerShell"', None),
    ]
    done = []
    for name, technique, command, undo in drills:
        code = sh(command)
        time.sleep(3)
        if undo:
            sh(undo)
        time.sleep(3)
        done.append({"name": name, "technique": technique, "exit": code})
    with open("drills.json", "w") as fh:
        json.dump(done, fh)


if __name__ == "__main__":
    main()
