"""Certificate expiry checker. Standard library only."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from dataclasses import dataclass, asdict
from datetime import date
from pathlib import Path


@dataclass
class Finding:
    severity: str
    hostname: str
    message: str
    days_left: int | None = None


def parse_date(value: str) -> date | None:
    value = (value or "").strip()
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


def is_yes(value: str) -> bool:
    return (value or "").strip().lower() in {"yes", "true", "1", "y"}


def check_rows(rows: list[dict], as_of: date, warn_days: int = 30,
               critical_days: int = 7) -> tuple[list[Finding], int]:
    """Return sorted findings and the count of clean certificates."""
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    clean = 0
    for row in rows:
        host = (row.get("hostname") or "").strip() or "(unknown host)"
        service = (row.get("service") or "").strip()
        label = f"{host} ({service})" if service else host
        key = (host.lower(), service.lower())
        before = len(findings)
        if key in seen:
            findings.append(Finding("warning", host,
                f"{label}: listed more than once, check for a duplicate row"))
        seen.add(key)
        if not (row.get("owner") or "").strip():
            findings.append(Finding("warning", host,
                f"{label}: no owner listed, nobody is clearly responsible for renewal"))
        expires = parse_date(row.get("expires_on") or "")
        if expires is None:
            findings.append(Finding("critical", host,
                f"{label}: missing or invalid expires_on date, expiry cannot be tracked"))
        else:
            days = (expires - as_of).days
            if days < 0:
                findings.append(Finding("critical", host,
                    f"{label}: expired {-days} day(s) ago on {expires.isoformat()}", days))
            elif days <= critical_days:
                findings.append(Finding("critical", host,
                    f"{label}: expires in {days} day(s) on {expires.isoformat()}", days))
            elif days <= warn_days:
                findings.append(Finding("warning", host,
                    f"{label}: expires in {days} day(s) on {expires.isoformat()}", days))
            if is_yes(row.get("auto_renew") or "") and 0 <= days <= 14:
                findings.append(Finding("warning", host,
                    f"{label}: auto-renew is on but expiry is {days} day(s) away, "
                    "renewal may be stuck", days))
        if len(findings) == before:
            clean += 1
    order = {"critical": 0, "warning": 1}
    findings.sort(key=lambda f: (order[f.severity],
                                 f.days_left if f.days_left is not None else 9999,
                                 f.hostname.lower()))
    return findings, clean


def load_rows(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None or "hostname" not in reader.fieldnames:
            raise ValueError("CSV needs at least a hostname column")
        return list(reader)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Flag certificates close to expiry")
    parser.add_argument("csv_file")
    parser.add_argument("--as-of", help="Check date, YYYY-MM-DD (default today)")
    parser.add_argument("--warn-days", type=int, default=30)
    parser.add_argument("--critical-days", type=int, default=7)
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    args = parser.parse_args(argv)
    if args.warn_days < args.critical_days or args.critical_days < 0:
        parser.error("--warn-days must be at least --critical-days, and both non-negative")
    as_of = parse_date(args.as_of) if args.as_of else date.today()
    if as_of is None:
        parser.error("--as-of must be YYYY-MM-DD")
    try:
        rows = load_rows(args.csv_file)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    findings, clean = check_rows(rows, as_of, args.warn_days, args.critical_days)
    critical = sum(1 for f in findings if f.severity == "critical")
    if args.json:
        print(json.dumps({"as_of": as_of.isoformat(), "certificates": len(rows),
                          "clean": clean, "critical": critical,
                          "findings": [asdict(f) for f in findings]}, indent=2))
    else:
        print("Certificate expiry check")
        print("========================")
        print(f"As of       : {as_of.isoformat()}")
        print(f"Certificates: {len(rows)}")
        print(f"Clean       : {clean}")
        print(f"Findings    : {len(findings)} ({critical} critical)")
        print()
        for f in findings:
            print(f"[{f.severity.upper()}] {f.message}")
        if not findings:
            print("No certificates need attention.")
    return 1 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
