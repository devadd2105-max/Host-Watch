# Test on a real Windows machine

Run on 24 December 2026 on a fresh GitHub-hosted Windows machine with Sysmon installed from Microsoft ([run log](https://github.com/devadd2105-max/Host-Watch/actions/runs/51498735566)). The workflow is in `.github/workflows/windows-test.yml`.

| What | Result |
|---|---|
| About two minutes of ordinary commands (199 events) | 0 alerts |
| 8 harmless imitations of attacks (170 events, 20 alerts) | 8 of 8 caught |
| Log clearing with a renamed copy of the program | missed, as expected |

The imitations: hidden PowerShell, a Run key, a scheduled task, a new user, certutil decoding a file, an antivirus exclusion, audit logging switched off, and caret-disguised log clearing.

What this does not show: the machine is new and quiet, so two minutes of it says little about false alarms on a busy office computer. The imitations were written by the same hand as the rules. The new-user command failed to create the account (Windows asked a question about the long password), so it was caught from the command line alone.
