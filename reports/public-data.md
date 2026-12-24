# Test on public attack recordings

Data: the atomic Windows recordings from [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets), real Windows event logs captured while known attack tools ran in a lab. 117 recordings were used.

## How the test was set up

Each recording was put in one of two halves by a fixed rule (the first byte of the SHA-256 of its name is even or odd). The rules were written while reading events from the first half only (59 recordings) and committed before the other half (58) was opened. I had seen the list of all recording titles and their technique labels beforehand, so the second half is unseen events, not unknown attacks.

"Alerted" means at least one medium or high finding. "Right technique" means a finding named the same parent ATT&CK technique as the dataset's label.

## Second half: the fair score

| Detector | Alerted | Right technique |
|---|---|---|
| Host-Watch | 45 of 58 | 34 of 54 labelled |
| Hop-Watch and Access-Audit (the earlier tools) | 16 of 58 | 13 of 54 |
| All three together | 51 of 58 | 41 of 54 |

Many recordings start with the lab clearing its own logs. Ignoring that one finding, Host-Watch alerted on 41 of 58, and all three together on 47.

## By kind of attack, second half

| Kind | Host-Watch alerted | With the earlier tools |
|---|---|---|
| Hiding and switching off defences | 21 of 22 | 21 of 22 |
| Stealing passwords | 13 of 14 | 13 of 14 |
| Persistence | 4 of 4 | 4 of 4 |
| Execution | 3 of 3 | 3 of 3 |
| Privilege escalation | 1 of 1 | 1 of 1 |
| Moving between machines | 2 of 10 | 8 of 10 |
| Discovery | 1 of 3 | 1 of 3 |
| Collection | 0 of 1 | 0 of 1 |

## First half, for comparison

Host-Watch alerted on 45 of 59 and named the right technique for 25 of 56. The halves are small, so a gap of this size between them is mostly which attacks landed in which half.

## False alarms

- On a made-up ordinary day of office and admin work (605 events, five machines): 7 medium findings, no high ones. The day was written by the same hand as the rules, so read this as a floor.
- In the lab recordings, Azure's own agent programs opening the sign-in process were flagged in 4 of 117. It is left as it was, so the scores match the committed rules.
- There is no labelled set of normal real-world Windows logs in this test, so the true false alarm rate is unknown.

## Changes made since

In December 2026 a review led to fixes: programs that only borrow a Windows program's name, Run keys pointing into AppData, quoted program paths when counting survey commands, and shortened forms of PowerShell's encoded-command switch. Both halves were run again and gave the same findings. The fixes were not written from the second half's events, but it is no longer scored against frozen rules.

## Run it again

`python3 -I scripts/score.py FOLDER held`, where FOLDER holds the unzipped recordings (the script explains the layout). The split is in `scripts/split.json`.
