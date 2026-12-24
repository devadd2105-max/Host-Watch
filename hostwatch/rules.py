"""The rules. Each returns (severity, title, technique, entity, evidence, next step) or nothing.

They describe what an attacker has to do on a Windows machine, not the names of particular tools
where that can be avoided. Techniques are MITRE ATT&CK ids."""
import re

from .events import base

I = re.IGNORECASE


def rx(p):
    return re.compile(p, I)


# per-user programs that start themselves from AppData on ordinary machines
APPDATA_USUAL = (r"microsoft\\onedrive\\onedrive\.exe|microsoft\\teams\\update\.exe|discord\\update\.exe|slack\\slack\.exe|"
                 r"spotify\\spotify\.exe|zoom\\bin\\zoom\.exe")
USERDIR = rx(r"\\(users\\[^\\]+\\(appdata|downloads|desktop|documents)|users\\public|programdata|windows\\temp|temp|tmp|perflogs|\$recycle\.bin)\\")
SHELL = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
SERVERS = {"w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "tomcat9.exe", "java.exe", "javaw.exe", "sqlservr.exe", "php-cgi.exe"}

# ---- command lines: (pattern, severity, title, technique, next step) ----
COMMANDS = [(rx(p), s, t, c, n) for p, s, t, c, n in [
    (r"\bauditpol(\.exe)?\b.*(/remove|/clear|:disable)", "high", "Audit logging was turned off", "T1685.001", "Turn the audit policy back on and find who ran this."),
    (r"\b(sc(\.exe)?\s+(\\\\\S+\s+)?(stop|delete|config)\s+\"?eventlog\b|stop-service\s+.*eventlog|net1?\s+stop\s+\"?eventlog)", "high", "The event log service is being stopped", "T1685.001", "Treat the machine's logs as incomplete from here."),
    (r"\b(wevtutil(\.exe)?\s+(cl|clear-log)\b|clear-eventlog|remove-eventlog)", "high", "Event logs are being erased", "T1685.005", "Get the logs from a central copy and check what happened before this."),
    (r"(set-mppreference.*-disable\w+\s+(\$true|1)|sc(\.exe)?\s+(stop|delete)\s+windefend|disableantispyware)", "high", "Antivirus is being switched off", "T1685", "Turn protection back on and scan the machine."),
    (r"(add-mppreference.*-exclusion(path|process|extension))", "high", "An antivirus exclusion was added", "T1685", "Remove the exclusion and check what is in that place."),
    (r"netsh.*(advfirewall|firewall)\b.*(state\s+off|opmode\s+(mode=)?disable)|set-netfirewallprofile.*-enabled\s+(\$?false|0)", "high", "The Windows firewall is being turned off", "T1686.003", "Turn the firewall back on."),
    (r"netsh.*(advfirewall\s+firewall\s+add\s+rule|interface\s+portproxy\s+add)|new-netfirewallrule", "medium", "A firewall opening or port forward was added", "T1686.003", "Check that someone meant to open this."),
    (r"installutil(\.exe)?\b.*(/logfile=\s|/logtoconsole=false|\s/u\s)", "high", "InstallUtil is being used to run code", "T1218.004", "Inspect the file it was given."),
    (r"wuauclt(\.exe)?\b.*/updatedeploymentprovider\b", "high", "The Windows Update client is being used to load a DLL", "T1218", "Inspect the DLL named on the command line."),
    (r"mavinject(\.exe)?\b.*/injectrunning", "high", "A DLL is being injected with Mavinject", "T1218", "Inspect the DLL and the target program."),
    (r"register-cimprovider\b.*-path\s+\S+\.dll", "high", "A DLL is being loaded as a management provider", "T1218", "Inspect the DLL."),
    (r"mshta(\.exe)?\b.*(https?:|javascript:|vbscript:|\.hta\b)", "high", "Mshta is running script", "T1218.005", "Read the script or address it was given."),
    (r"regsvr32(\.exe)?\b.*(/i:\s*https?:|scrobj\.dll)", "high", "Regsvr32 is running a remote or script object", "T1218.010", "Read the script it loaded."),
    (r"rundll32(\.exe)?\b.*(javascript:|vbscript:)", "high", "Rundll32 is running script", "T1218.011", "Read the script."),
    (r"cmstp(\.exe)?\b.*\s/(s|au|ni)\b.*\.inf", "high", "CMSTP is being used to run code", "T1218.003", "Inspect the .inf file."),
    (r"\bhh(\.exe)?\"?\s+.*\\(users|programdata|temp)\\.*\.chm", "medium", "A help file from a user-writable folder was opened", "T1218.001", "Inspect the .chm file."),
    (r"control(\.exe)?\"?\s+.*\\(users|programdata|temp)\\\S*\.cpl|control_rundll\s+.*\\(users|programdata|temp)\\", "high", "A control panel item from a user-writable folder was run", "T1218.002", "Inspect the .cpl file."),
    (r"wmic(\.exe)?\b.*/format:\s*\"?(https?:|\\\\|[a-z]:\\).*", "high", "WMIC is running script from a style sheet", "T1220", "Read the .xsl file."),
    (r"(bitsadmin(\.exe)?\b.*/(transfer|addfile|setnotifycmdline|resume)|start-bitstransfer)", "medium", "A background transfer job was used", "T1197", "Check what was downloaded and whether a command is attached."),
    (r"certutil(\.exe)?\b.*(-urlcache|-verifyctl.*-split)", "high", "Certutil is being used to download a file", "T1105", "Find and inspect the file."),
    (r"certutil(\.exe)?\b.*-decode(hex)?\b", "medium", "Certutil is decoding a file", "T1140", "Inspect the decoded file."),
    (r"\breg(\.exe)?\s+save\s+\"?hk(lm|ey_local_machine)\\(sam|security|system)\b", "high", "The password hash stores are being copied", "T1003.002", "Assume local passwords are known; reset them."),
    (r"(esentutl(\.exe)?\b.*/vss|copy\s+.*harddiskvolumeshadowcopy\S*\\(windows\\)?(ntds|system32\\config))", "high", "A locked system file is being copied from a shadow copy", "T1003.002", "Check which file was taken."),
    (r"(ntdsutil\b.*(ifm|snapshot)|vssadmin(\.exe)?\s+create\s+shadow)", "high", "The domain password database may be getting copied", "T1003.003", "Check for a copy of ntds.dit."),
    (r"(comsvcs(\.dll)?[\",\s]+(#24|minidump)|procdump\S*\b.*\blsass)", "high", "The memory of the sign-in process is being dumped", "T1003.001", "Reset the passwords of everyone signed in to this machine."),
    (r"(sekurlsa::|lsadump::|kerberos::(ptt|golden)|invoke-mimikatz)", "high", "Credential theft commands were run", "T1003", "Isolate the machine and reset the affected passwords."),
    (r"\b(asktgt|asktgs|kerberoast|asreproast)\b.*(/rc4:|/user:|/outfile:|/ptt|/aes256:)|\s/ptt\b", "high", "Kerberos tickets are being requested or injected", "T1558", "Reset the account's password and check its recent use."),
    (r"\b(seatbelt|sharphound|sharpup|winpeas|rubeus)(\.exe)?\b", "high", "A known attack or survey tool was run", "T1082", "Find where it came from."),
    (r"schtasks(\.exe)?\b.*/create\b.*(powershell|cmd(\.exe)?\s*/c|-enc|mshta|wscript|https?:|\\appdata\\|\\temp\\|\\programdata\\)", "high", "A scheduled task that runs a script or hidden command was created", "T1053.005", "Delete the task after saving its details."),
    (r"\bsc(\.exe)?\s+(\\\\\S+\s+)?(config|create)\b.*binpath=\s*.*(powershell|cmd(\.exe)?\s|%comspec%|\\temp\\|\\appdata\\|\\programdata\\|\\\\\.\\pipe)", "high", "A service was pointed at a shell or script", "T1543.003", "Restore the service's program path."),
    (r"\bnet1?(\.exe)?\"?\s+user\s+.*/add\b|new-localuser\b", "medium", "A user account is being created from the command line", "T1136.001", "Check that this account should exist."),
    (r"\bnet1?(\.exe)?\"?\s+(localgroup|group)\s+\"?(administrators|domain admins|enterprise admins)\"?\s+.*/add|add-localgroupmember\s+.*administrators", "high", "An account is being made an administrator", "T1098", "Remove it unless it was approved."),
    (r"wmic(\.exe)?\"?\s+.*/node:.*process\s+call\s+create", "high", "A program is being started on another machine with WMI", "T1047", "Check the target machine."),
    (r"(-e(c|n(c(o(d(e(d(c(o(m(m(a(nd?)?)?)?)?)?)?)?)?)?)?)?)?\s+[A-Za-z0-9+/=]{40,})", "high", "PowerShell was given a hidden (encoded) command", "T1059.001", "Decode the command and read it."),
    (r"powershell.*(downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient).*(\|\s*iex|invoke-expression|\biex\b)|iex\s*\(?\s*\(?new-object\s+net\.webclient", "high", "PowerShell is downloading and running code", "T1059.001", "Read what was downloaded."),
    (r"(\\\\\.\\pipe\\(msse-|msagent_|postex_)|\b(msse-\d+-server|msagent_[0-9a-f]+|postex_[0-9a-z_]+)\b)", "high", "A named pipe used by a well-known attack framework appeared", "T1055", "Isolate the machine."),
    (r"python\S*\s+-m\s+(http\.server|simplehttpserver)", "medium", "A web server was started to share files", "T1105", "Check what was being served."),
]]

# ---- registry: (key pattern, value pattern or None, severity, title, technique, next step) ----
REGISTRY = [(rx(k), rx(v) if v else None, s, t, c, n) for k, v, s, t, c, n in [
    (r"\\control\\minint(\\|$)", None, "high", "A registry key that stops event logging was created", "T1685.001", "Delete the MiniNt key and restart."),
    (r"\\services\\(netprofm|windefend|sense|mpssvc|sysmon\w*)\\start$", r"0x00000004|^4$", "high", "A service that logging or protection depends on was disabled", "T1685.001", "Set the service back to automatic."),
    (r"\\services\\eventlog\\start$", r"0x00000004|^4$", "high", "The event log service was disabled", "T1685.001", "Set it back to automatic."),
    (r"\\services\\eventlog\\[^\\]+\\file$", None, "high", "An event log was moved to another file", "T1685.001", "Restore the log's path."),
    (r"\\winevt\\channels\\[^\\]+\\enabled$", r"0x00000000|^0$", "medium", "An event log channel was disabled", "T1685.001", "Enable it again."),
    (r"processcreationincludecmdline_enabled$", r"0x00000000|^0$", "high", "Command line logging was turned off", "T1685.001", "Turn it back on."),
    (r"\\(scriptblocklogging|modulelogging|transcription)\\enable\w+$", r"0x00000000|^0$", "high", "PowerShell logging was turned off", "T1685.001", "Turn it back on."),
    (r"\\windows defender\\.*\\(disable(antispyware|realtimemonitoring|behaviormonitoring|ioavprotection|onaccessprotection))$", r"0x00000001|^1$", "high", "Antivirus protection was disabled in the registry", "T1685", "Turn protection back on."),
    (r"\\windows defender\\exclusions\\", None, "high", "An antivirus exclusion was added", "T1685", "Remove it."),
    (r"\\firewallpolicy\\\w+profile\\enablefirewall$", r"0x00000000|^0$", "high", "The Windows firewall was turned off", "T1686.003", "Turn it back on."),
    (r"\\control\\lsa\\(security packages|authentication packages|notification packages)$", None, "high", "A component that sees passwords was registered", "T1547.005", "Check every DLL listed there."),
    (r"\\wdigest\\uselogoncredential$", r"0x00000001|^1$", "high", "Windows was told to keep passwords readable in memory", "T1112", "Set it back to 0 and reset passwords."),
    (r"\\image file execution options\\[^\\]+\\debugger$", None, "high", "A program was hijacked to start another (debugger setting)", "T1546.012", "Remove the Debugger value."),
    (r"\\environment\\userinitmprlogonscript$", None, "high", "A logon script was planted", "T1037.001", "Remove the value and inspect the script."),
    (r"\\(ms-settings|mscfile|exefile)\\shell\\(open|runas)\\command", None, "high", "A registry change used to skip the admin prompt", "T1548.002", "Delete the key and check what ran with admin rights."),
    (r"\\winlogon\\(shell|userinit)$", r"^(?!(explorer\.exe|.*\\userinit\.exe,?)$)", "high", "What runs at sign-in was changed", "T1547.004", "Restore Shell and Userinit."),
    (r"^(hku|hkcu)\\.*\\classes\\clsid\\\{[^}]+\}\\(inprocserver32|localserver32)", r"\\(appdata|temp|programdata|users\\public)\\", "high", "A per-user COM entry points at a file in a user folder", "T1546.015", "Delete the entry and inspect the file."),
    (r"\\currentversion\\(windows\\appinit_dlls)$", r".", "high", "A DLL was set to load into every program", "T1546.012", "Clear AppInit_DLLs."),
    (r"\\currentversion\\(run|runonce)\\[^\\]+$", r"powershell|cmd(\.exe)?\s*/c|mshta|wscript|cscript|rundll32|regsvr32|\\temp\\|\\programdata\\|\\users\\public\\|-enc\b|https?:", "high", "A script or hidden command was set to run at every sign-in", "T1547.001", "Remove the Run value and inspect what it starts."),
    (r"\\currentversion\\(run|runonce)\\[^\\]+$", r'^\s*"?(%(local)?appdata%|(%userprofile%|[a-z]:\\users\\[^\\"]+)\\appdata\\(local|locallow|roaming))\\(?!(' + APPDATA_USUAL + r')(?=["\s]|$))', "medium", "A program in AppData was set to run at every sign-in", "T1547.001", "Check that someone installed it; if not, remove the Run value and keep a copy of the file."),
    (r"\\services\\[^\\]+\\(imagepath|parameters\\servicedll)$", r"powershell|cmd(\.exe)?\s|%comspec%|\\temp\\|\\appdata\\|\\users\\public\\|\\\\\.\\pipe", "high", "A service now starts a shell or a file from a user folder", "T1543.003", "Restore the service's program path."),
]]

# ---- PowerShell script text (backticks and quotes' splitting removed) ----
SCRIPTS = [(rx(p), s, t, c, n) for p, s, t, c, n in [
    (r"amsiinitfailed|amsiutils|amsiscanbuffer", "high", "A script is blinding the antivirus hook (AMSI)", "T1685", "Read the whole script."),
    (r"cachedgrouppolicysettings.*scriptblocklogging", "high", "A script is switching off PowerShell logging", "T1685.001", "Treat later script logs as incomplete."),
    (r"invoke-mimikatz|sekurlsa::|lsadump::|dumpcreds", "high", "A script runs credential theft commands", "T1003", "Isolate and reset passwords."),
    (r"promptforcredential|\$host\.ui\.promptforcredential|credui(promptforwindowscredentials)", "medium", "A script is asking the user for a password", "T1056.002", "Ask the user whether they typed one."),
    (r"windows\.security\.credentials\.passwordvault|vaultenumerateitems|vaultcmd", "high", "A script is reading saved passwords", "T1555.004", "Change the saved passwords."),
    (r"net\.httplistener", "medium", "A script started its own web listener", "T1059.001", "Check what connects to it."),
    (r"(add-exfiltration|virtualallocex|createremotethread|writeprocessmemory).*(virtualallocex|createremotethread|writeprocessmemory)", "high", "A script is injecting code into another program", "T1055", "Isolate the machine."),
    (r"control\\lsa\\(jd|skew1|gbg)\b|sam\\sam\\domains", "high", "A script is reading the keys that unlock stored password hashes", "T1003.002", "Assume local passwords are known; reset them."),
    (r"\b(get-netsession|get-netlocalgroup(member)?|get-netloggedon|invoke-userhunter|find-localadminaccess|invoke-sharefinder|get-domaingroupmember)\b", "medium", "A script is surveying accounts and machines on the network", "T1087", "Check whether this is a planned audit."),
    (r"set-service\b.*\b(eventlog|netprofm|windefend|sense|wdnissvc|mpssvc|sysmon\w*)\b.*disabled|stop-service\b.*\b(windefend|mpssvc|sysmon\w*)\b", "high", "A service that logging or protection depends on is being disabled", "T1685.001", "Set the service back and check what ran meanwhile."),
    (r"set-mppreference\s+.*-disable\w+\s+\$?true|add-mppreference\s+.*-exclusion", "high", "A script is weakening the antivirus", "T1685", "Restore protection."),
]]

DISCOVERY = rx(r"\bnet1?(\.exe)?\"?\s+(user|group|localgroup|view|session|share)\b(?!.*/add)|\bwhoami\b.*/(all|groups|priv)|\bnltest\b|\bquser\b|\bqwinsta\b|\bdsquery\b|\bnetstat\b\s+-\w*o|\btasklist\b|\bsysteminfo\b|get-netsession|get-netlocalgroup|get-domain(group|user|computer)")
# signed Windows programs that legitimately create threads elsewhere
THREADERS = {"csrss.exe", "wininit.exe", "services.exe", "svchost.exe", "lsass.exe", "smss.exe", "msmpeng.exe", "wmiprvse.exe", "dwm.exe", "winlogon.exe", "vmtoolsd.exe", "system"}
# where those programs really live: a file that only borrows the name does not get their pass
THEIR_HOME = rx(r"^([a-z]:\\windows\\(system32|syswow64)\\(wbem\\)?[^\\]+$|[a-z]:\\program files( \(x86\))?\\|[a-z]:\\programdata\\microsoft\\windows defender\\platform\\)")
REPLICATION = ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2", "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")


def clip(s, n=220):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n] + "..."


def uncaret(cmd):
    """cmd.exe drops a lone ^ before running a command, so wev^tutil runs wevtutil. ^^ means one real ^."""
    return re.sub(r"\^(.)", r"\1", cmd)


def command(cmd, image, parent):
    out = []
    name, pname = base(image), base(parent)
    cmd = re.sub(r'^\s*"([^"]+\.exe)"', r"\1", cmd, flags=I)      # "C:\...\reg.exe" save  ->  C:\...\reg.exe save
    plain = uncaret(cmd)
    for pattern, sev, title, tech, step in COMMANDS:
        if pattern.search(plain):
            out.append((sev, title, tech, name, clip(cmd), step))
    if name in SHELL and pname in SERVERS:
        out.append(("high", f"The server program {pname} started a shell", "T1505.003", pname, clip(cmd), "Look for a planted page or an unpatched flaw in the server."))
    if name in ("wscript.exe", "cscript.exe") and re.search(r"\\(users|programdata|temp)\\.*\.(vbs|vbe|js|jse|wsf)\b", cmd, I):
        out.append(("medium", "A script from a user-writable folder was run", "T1059.005", name, clip(cmd), "Read the script."))
    if pname in ("wscript.exe", "cscript.exe", "mshta.exe", "winword.exe", "excel.exe", "outlook.exe", "powerpnt.exe", "hh.exe") and name in ("cmd.exe", "powershell.exe", "pwsh.exe"):
        out.append(("high", f"{pname} started a command shell", "T1204.002", pname, clip(cmd), "Find the document or script that was opened."))
    if re.match(r'"?[a-z]:\\(tmp|temp|users\\public|perflogs|windows\\temp)\\', cmd.strip(), I) and name.endswith(".exe"):
        out.append(("medium", "A program is running from a temporary or shared folder", "T1204.002", name, clip(cmd), "Check where the program came from."))
    return out


def registry(key, value, image):
    for k, v, sev, title, tech, step in REGISTRY:
        if k.search(key) and (v is None or v.search(value or "")):
            return [(sev, title, tech, clip(key, 160), clip(f"{base(image)} set {key} = {value}"), step)]
    return []


def script(text):
    text = text.replace("`", "")
    text = re.sub(r"['\"]\s*\+\s*['\"]", "", text)              # 'Am'+'siUtils' -> 'AmsiUtils'
    out = []
    for pattern, sev, title, tech, step in SCRIPTS:
        m = pattern.search(text)
        if m:
            start = max(0, m.start() - 60)
            out.append((sev, title, tech, "powershell script", clip(text[start:start + 200]), step))
    return out


def windows_own(path):
    """One of THREADERS by name, and running from its real place (or logged with no path, as "System" is)."""
    return base(path) in THREADERS and ("\\" not in path or bool(THEIR_HOME.match(path)) and ".." not in path)


def lsass_access(source, granted, trace):
    """Another program opening the sign-in process: how passwords are read out of memory."""
    try:
        mask = int(granted, 16)
    except ValueError:
        return []
    name = base(source)
    if windows_own(source):
        return []
    reads = mask & 0x10
    unbacked = "UNKNOWN" in trace                      # code running from memory with no file behind it
    odd = name in SHELL or name in THREADERS or bool(USERDIR.search(source))   # in THREADERS here means a borrowed name
    if not (unbacked or (reads and (odd or not re.match(r"[a-z]:\\(windows|windowsazure|program files)", source, I)))):
        return []
    return [("high", f"{name} reached into the memory of the sign-in process", "T1003.001", name, clip(f"{source} opened lsass.exe with access {granted}"),
             "Reset the passwords of everyone signed in to this machine.")]


def event(e):
    """Findings for one event."""
    i, ch = e["_id"], e["_channel"].lower()
    sysmon = "sysmon" in ch
    if i == "1" and sysmon:
        return command(str(e.get("CommandLine") or ""), e.get("Image"), e.get("ParentImage"))
    if i == "4688":
        return command(str(e.get("CommandLine") or e.get("NewProcessName") or ""), e.get("NewProcessName"), e.get("ParentProcessName"))
    if i in ("12", "13") and sysmon:
        key = str(e.get("TargetObject") or "")
        if i == "12" and not re.search(r"\\minint$|exclusions\\", key, I):
            return []
        if str(e.get("EventType")) in ("DeleteKey", "DeleteValue"):
            return []
        return registry(key, str(e.get("Details") or ""), e.get("Image"))
    if i == "4104":
        return script(str(e.get("ScriptBlockText") or ""))
    if i == "4103":
        return script(str(e.get("Payload") or ""))
    if i == "10" and sysmon and base(e.get("TargetImage")) == "lsass.exe":
        return lsass_access(str(e.get("SourceImage") or ""), str(e.get("GrantedAccess") or ""), str(e.get("CallTrace") or ""))
    if i == "11" and sysmon:
        target, image = str(e.get("TargetFilename") or ""), base(e.get("Image"))
        if re.search(r"\\start menu\\programs\\startup\\[^\\]+\.(exe|dll|bat|cmd|vbs|js|ps1|hta|lnk|url)$", target, I) and image not in ("msiexec.exe",):
            return [("high", "A file was put in a Startup folder", "T1547.001", base(target), clip(f"{image} wrote {target}"), "Remove the file after saving a copy.")]
        if re.search(r"lsass[^\\]*\.dmp$", target, I):
            return [("high", "A dump of the sign-in process was written to disk", "T1003.001", base(target), clip(f"{image} wrote {target}"), "Delete the file and reset the passwords of signed-in users.")]
        return []
    if i == "8" and sysmon:
        source, target = str(e.get("SourceImage") or ""), str(e.get("TargetImage") or "")
        src, dst = base(source), base(target)
        if src and not windows_own(source) and source.lower() != target.lower():
            sev = "high" if src in SHELL or src in THREADERS or USERDIR.search(str(e.get("SourceImage"))) or "windows\\system32\\wuauclt" in str(e.get("SourceImage")).lower() else "medium"
            return [(sev, f"{src} started a thread inside another program", "T1055", f"{src} -> {dst}", clip(f"{e.get('SourceImage')} -> {e.get('TargetImage')}"), "Check whether either program should be doing this.")]
        return []
    if i in ("19", "20", "21") and sysmon or i == "5861":
        return [("high", "A WMI event subscription was registered", "T1546.003", "wmi subscription", clip(e.get("Query") or e.get("Destination") or e.get("Message") or ""), "List subscriptions and remove ones nobody set up.")]
    if i == "4698":
        xml = str(e.get("TaskContent") or e.get("Message") or "")
        if re.search(r"powershell|cmd\.exe|mshta|wscript|-enc|https?://(?!schemas)|\\appdata\\|\\temp\\|\\programdata\\", xml, I):
            return [("high", "A scheduled task that runs a script or hidden command was created", "T1053.005", str(e.get("TaskName") or ""), clip(xml), "Delete the task after saving it.")]
        return []
    if i in ("7045", "4697"):
        path = str(e.get("ImagePath") or e.get("ServiceFileName") or "")
        if re.search(r"powershell|cmd(\.exe)?\s|%comspec%|\\temp\\|\\appdata\\|\\users\\public\\|\\\\\.\\pipe", path, I):
            return [("high", "A service that runs a shell or a file from a user folder was installed", "T1543.003", str(e.get("ServiceName") or ""), clip(path), "Stop and remove the service after saving its details.")]
        return []
    if i == "1102" or i == "104" and "system" in ch:
        return [("medium", "An event log was cleared", "T1685.005", "event log", clip(e.get("Message") or ""), "Check who cleared it and why.")]
    if i == "4719":
        who = str(e.get("SubjectUserSid") or "") + str(e.get("Message") or "")
        if "S-1-5-18" not in who:
            return [("medium", "A person changed the audit policy", "T1685.001", "audit policy", clip(e.get("Message") or ""), "Check the change was planned.")]
        return []
    if i == "4720":
        return [("medium", "A new user account was created", "T1136.001", str(e.get("TargetUserName") or ""), clip(e.get("Message") or ""), "Check that this account should exist.")]
    if i in ("4728", "4732", "4756") and re.search(r"admin", str(e.get("TargetUserName") or ""), I):
        return [("high", "An account was added to an administrators group", "T1098", str(e.get("TargetUserName")), clip(e.get("Message") or ""), "Remove it unless it was approved.")]
    if i == "4662":
        props = str(e.get("Properties") or "").lower()
        if any(g in props for g in REPLICATION) and not str(e.get("SubjectUserName") or "").endswith("$"):
            return [("high", "A user account asked to copy the domain's passwords (DCSync)", "T1003.006", "directory replication", clip(f"{e.get('SubjectUserName')} used replication rights"), "Isolate the account and plan a password reset for the domain.")]
    return []
