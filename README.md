# Certificate Expiry Monitor

A small Python CLI that reads a certificate inventory CSV and flags
the certificates that need attention before they expire and take a
service down with them.

*Portfolio project by Jay Doshi, built to demonstrate IT support and
systems administration basics. The sample inventory is made up, not
from a real workplace.*

## Why I built it

An expired TLS certificate is one of the most avoidable outages in
IT. The date was known the day the certificate was issued, but it
sits in a spreadsheet nobody opens until browsers start showing
warnings. This tool takes one inventory export, one row per
certificate, and puts every problem in a single sorted list,
critical findings first, so it can be checked in a minute each week
or wired into a script through its exit code.

## What it checks

- Certificate already expired (critical)
- Expiry within 7 days by default (critical), or within 30 days
  (warning), both configurable
- Missing or invalid `expires_on` date, so expiry cannot be tracked
  at all (critical)
- Auto-renew switched on but expiry is 14 days away or less, which
  usually means the renewal is stuck (warning)
- No owner listed, so nobody is clearly responsible for renewal
  (warning)
- The same hostname and service listed more than once (warning)
- A by owner summary at the end of the report, critical counts
  first, so renewal work can be routed to the right team.
  Certificates with no owner are grouped as (unassigned) instead of
  being dropped. The same grouping is in the JSON output as
  `by_owner`, and every finding carries its owner.

## Tech

Python 3.10+ standard library only. No external dependencies.

## Usage

Input CSV columns: `hostname, service, issuer, expires_on, owner,
auto_renew`, with dates such as `2027-01-18`. Sample data is in
`data/sample_certificates.csv`.

```bash
git clone https://github.com/jaydoshi2510/certificate-expiry-monitor.git
cd certificate-expiry-monitor
python3 cert_monitor.py data/sample_certificates.csv --as-of 2026-12-25
```

Real output from the sample file:

```text
Certificate expiry check
========================
As of       : 2026-12-25
Certificates: 6
Clean       : 2
Findings    : 5 (3 critical)

[CRITICAL] old-app.example.com (web): expired 5 day(s) ago on 2026-12-20
[CRITICAL] vpn.example.com (vpn): expires in 4 day(s) on 2026-12-29
[CRITICAL] legacy.example.com (web): missing or invalid expires_on date, expiry cannot be tracked
[WARNING] mail.example.com (smtp): expires in 24 day(s) on 2027-01-18
[WARNING] mail.example.com (smtp): no owner listed, nobody is clearly responsible for renewal

By owner (route the renewal work):
  it-support: 2 critical, 0 warning
  network-team: 1 critical, 0 warning
  (unassigned): 0 critical, 2 warning
```

More options:

```bash
# JSON report for piping into other tools
python3 cert_monitor.py data/sample_certificates.csv --json

# Longer runway: warn at 60 days, critical at 14 days
python3 cert_monitor.py certificates.csv --warn-days 60 --critical-days 14
```

Exit codes: `0` when there are no critical findings, `1` when at
least one critical finding exists, `2` for usage or file errors, so
a scheduled script can alert only when something is actually wrong.

## Tests

22 unit tests covering each check, the exact warning and critical
boundaries, duplicate rows, stuck auto-renew, sorting, the by owner
summary, and the CLI
exit codes:

```bash
python3 -m unittest discover -s tests -v
# Ran 22 tests
# OK
```

## Project structure

```text
certificate-expiry-monitor/
  cert_monitor.py                 the checker and CLI
  data/sample_certificates.csv    made-up sample inventory
  tests/test_cert_monitor.py
  LICENSE
  README.md
```

## Limitations

- It checks the inventory, not the live certificates. If the CSV is
  out of date, the report is too. A real deployment would also probe
  each host and compare the served certificate with the inventory.
- One simple CSV format. Real certificate tools each export
  differently, so a real deployment would need a small adapter.
- Dates only, no times. A certificate expiring later today counts
  as 0 days left, which is critical, so that case is still caught.

## License

MIT, see [LICENSE](LICENSE). Copyright 2026 Jay Doshi.
