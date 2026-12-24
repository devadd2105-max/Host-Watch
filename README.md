<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Host-Watch: attacks on a Windows machine, from its event logs" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Host-Watch/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Host-Watch

Finds attacks on a Windows machine itself, from its event logs: programs that should not be running, passwords being stolen, logging being switched off, and ways of staying on the machine. It is the Windows host detector in the [Defence-Hub](https://github.com/devadd2105-max/Defence-Hub) set, and also runs on its own with nothing but Python.

```
python3 -m hostwatch check LOGS_FOLDER
python3 -m hostwatch check events.json --format md
python3 -m hostwatch check LOGS --format alerts > alerts.jsonl
python3 -m hostwatch simulate
```

It reads Windows events saved as JSON lines or a JSON array, flat or in the Winlogbeat shape. Passwords and ticket hashes written in the usual ways on command lines (such as `/password:`, `/rc4:` or `net user NAME PASSWORD`) are masked in the findings; other forms are not.

## What it looks for

| Stage | Examples |
|---|---|
| Execution | hidden PowerShell commands, built-in Windows programs used to run code, a web server or document starting a shell |
| Persistence | Run keys, scheduled tasks, services, WMI subscriptions, sign-in settings, new accounts |
| Stealing passwords | another program reading the sign-in process, copies of the password stores, DCSync |
| Switching off defences | audit policy, event log, command line and PowerShell logging, antivirus, firewall |

## Tested on public attack recordings

The rules were written from one half of 117 lab recordings and scored once on the other half: an alert on 45 of 58 attacks (41 if the lab clearing its own logs is ignored), against 16 for the two earlier tools. The full method, scores and false alarms are in [the test report](reports/public-data.md).

## Tested on a real Windows machine

On a fresh machine with Sysmon it caught 8 of 8 harmless imitations of attacks and raised no alert on two minutes of ordinary commands. Details and caveats are in [the Windows test](reports/windows-test.md).

## Limits

- Moving between machines is mostly missed (2 of 10). Run [Hop-Watch](https://github.com/devadd2105-max/Hop-Watch) beside it.
- A single command that lists users or groups is rated low and not alerted, because admins type it too. Three or more different ones within 10 minutes are.
- Easy disguises get past it: `python3 scripts/hard_cases.py` shows 6 of 10 caught. A renamed program, quotes inside a word, a word built from a variable and the same job done through WMI are not seen.
- Many ordinary apps start themselves from AppData. Apart from a short list (OneDrive, Teams, Discord, Slack, Spotify, Zoom), each gets a medium alert to review, and something that takes one of those listed paths is let through.
- It reads logs after the fact. It does not block anything.
- It needs the logging to be on: Sysmon, process creation with command lines, and PowerShell script block logging see the most.
- Tested on lab recordings and one throwaway machine, not on a real organisation's computers.
