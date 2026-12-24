"""An ordinary day on a few office machines, including admin jobs that can look like attacks.
Made up, and written by the same hand as the rules, so treat the count as a floor, not a promise."""
import random
from datetime import datetime, timedelta, timezone

from .events import flat

SYS = "C:\\Windows\\System32\\"
EVERYDAY = [
    ("explorer.exe", "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "\"WINWORD.EXE\" /n \"C:\\Users\\{u}\\Documents\\plan.docx\""),
    ("explorer.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe --profile-directory=Default"),
    ("services.exe", SYS + "svchost.exe", SYS + "svchost.exe -k netsvcs -p -s gpsvc"),
    ("svchost.exe", SYS + "gpupdate.exe", "gpupdate.exe /target:computer"),
    ("cmd.exe", SYS + "ipconfig.exe", "ipconfig /all"),
    ("cmd.exe", SYS + "ping.exe", "ping fileserver"),
    ("svchost.exe", "C:\\Users\\{u}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe", "OneDrive.exe /background"),
]
ADMIN = [
    ("cmd.exe", SYS + "net.exe", "net user {u} /domain"),
    ("powershell.exe", SYS + "schtasks.exe", "schtasks /create /tn Backup /tr D:\\tools\\backup.exe /sc daily"),
    ("powershell.exe", SYS + "netsh.exe", "netsh advfirewall firewall add rule name=Printer dir=in action=allow protocol=TCP localport=9100"),
    ("cmd.exe", SYS + "sc.exe", "sc config Spooler start= auto"),
    ("services.exe", "C:\\Windows\\Temp\\chrome_installer\\setup.exe", "C:\\Windows\\Temp\\chrome_installer\\setup.exe --system-level"),
    ("powershell.exe", SYS + "reg.exe", "reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall"),
    ("msiexec.exe", SYS + "cmd.exe", "cmd /c echo installed"),
]
RUNKEYS = [("OneDrive.exe", "OneDrive", "\"C:\\Users\\{u}\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background"),
           ("setup.exe", "Teams", "C:\\Users\\{u}\\AppData\\Local\\Microsoft\\Teams\\Update.exe --processStart Teams.exe")]


def ordinary_day(seed, machines=5):
    r = random.Random(seed)
    start = datetime(2026, 12, 1, 0, 30, tzinfo=timezone.utc)
    out = []
    for m in range(machines):
        host, user = f"PC{m + 1:02d}", r.choice(["mei", "arun", "wei", "siti", "tom"])
        for _ in range(120):
            parent, image, cmd = r.choice(EVERYDAY if r.random() < 0.93 else ADMIN)
            t = start + timedelta(seconds=r.randrange(36000))
            out.append(flat({"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": host, "UtcTime": t.isoformat(), "User": user,
                             "Image": image.format(u=user), "CommandLine": cmd.format(u=user), "ParentImage": parent}))
        image, name, value = r.choice(RUNKEYS)
        out.append(flat({"EventID": 13, "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": host, "UtcTime": start.isoformat(), "Image": image,
                         "TargetObject": f"HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\{name}", "Details": value.format(u=user)}))
    out.sort(key=lambda e: e["_time"])
    return out
