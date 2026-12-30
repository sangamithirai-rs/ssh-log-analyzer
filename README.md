# SSH Log Analyzer

A small Python tool that reads SSH logs and flags suspicious logins.

## Detections
| Rule | MITRE ATT&CK |
|---|---|
| Many failures from one IP in a time window | T1110.001 |
| Many usernames from one IP in a time window | T1110.003 |
| Successful login after repeated failures | T1110, T1078 |

## Run
    python3 analyzer.py attack_sample.log --failures 3 --users 3 --minutes 5
    python3 -m unittest -v

If you leave out a limit, the tool asks for it.
The sample logs are made up.

## Sample output (limits: 3, 3, 5 minutes)
    [MEDIUM] Password guessing (T1110.001): 192.0.2.10 had 4 failures in the window
        First failure: 2026-12-29 10:00:01+00:00
        Last failure:  2026-12-29 10:00:25+00:00
        Usernames:     admin, student, test
    [MEDIUM] Possible password spraying (T1110.003): 192.0.2.10 tried 3 usernames in the window
    [HIGH] Possible compromise (T1110, T1078): 192.0.2.10: student logged in at 2026-12-29 10:00:40+00:00 after 4 failures

Add `--report report.txt` to also save the alerts to a file.

`normal_sample.log` (one typo, then success) gives no alerts.

## Investigation (simulated)
- What happened: 192.0.2.10 failed 4 logins using 3 usernames, then logged in as `student`, all within 40 seconds.
- Why it is suspicious: many quick failures followed by a success suggests a password was guessed.
- What I would check next: ask the account owner, review what was done after the login, and if it was not them, end the session, reset the password and block the IP.

## Limitations
- Slow attacks, or attacks from many IPs, can stay under the limits.
- Logs do not show which password was tried, so spraying is only a guess.
- Reads a saved file, not live logs.
- Expects ISO-format timestamps.
