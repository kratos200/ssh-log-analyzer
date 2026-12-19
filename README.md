# SSH Log Analyzer

A command line tool that reads Linux SSH authentication logs and flags attacks: brute force attempts, username spraying, and logins that succeeded after a string of failures (a sign an account may have been compromised).

Built with Python's standard library only, so there's nothing to install.

## What it detects

| Alert | Severity | How it works |
|---|---|---|
| Possible compromise | CRITICAL | An IP logs in successfully after failing several times |
| Brute force | HIGH | An IP fails too many logins inside a sliding time window |
| Username spraying | MEDIUM | An IP tries many different usernames |

It also reports the top attacking IPs, the most targeted usernames, and failed attempts by hour.

## Usage

```bash
python3 generate_sample_log.py
python3 analyze.py sample_auth.log --year 2026
```

On a real Linux server:

```bash
sudo python3 analyze.py /var/log/auth.log
```

On RHEL or Fedora the file is `/var/log/secure`. On systems that only use journald:

```bash
journalctl -u ssh -o short-iso > ssh.log
python3 analyze.py ssh.log
```

### Options

```
--threshold N     failed logins that count as brute force (default 10)
--window M        brute force window in minutes (default 5)
--spray-users N   distinct usernames that count as spraying (default 5)
--year YYYY       year for classic syslog timestamps, which leave it out
--json PATH       save the full report as JSON
--csv PATH        save alerts as CSV
```

## Tests

```bash
python3 -m unittest
```

## Project layout

```
analyze.py              command line entry point
sshlog/parser.py        turns log lines into events (syslog and ISO timestamps)
sshlog/detector.py      detection rules
sshlog/report.py        terminal report, JSON and CSV export
generate_sample_log.py  builds a realistic test log with planted attacks
tests/                  unit tests
```
