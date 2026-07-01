#!/usr/bin/env python3
"""Parse sanitized Linux authentication logs and detect suspicious login patterns."""

from __future__ import annotations

import argparse
import csv
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path


AUTH_LINE_PATTERN = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>\S+):\s+"
    r"(?P<message>.*)$"
)

FAILED_PATTERN = re.compile(
    r"Failed password for (?:(?P<invalid>invalid user)\s+)?"
    r"(?P<account>[\w.-]+) from (?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SUCCESS_PATTERN = re.compile(
    r"Accepted \w+ for (?P<account>[\w.-]+) "
    r"from (?P<source_ip>\d{1,3}(?:\.\d{1,3}){3})"
)


@dataclass(frozen=True)
class AuthEvent:
    timestamp: datetime
    host: str
    account: str
    source_ip: str
    outcome: str
    invalid_user: bool
    raw_message: str


@dataclass(frozen=True)
class Finding:
    finding_type: str
    timestamp: datetime
    account: str
    source_ip: str
    event_count: int
    severity: str
    details: str


def parse_auth_log_line(line: str, default_year: int | None = None) -> AuthEvent | None:
    """Parse one sshd-style auth log line into a normalized event."""
    match = AUTH_LINE_PATTERN.match(line.strip())
    if not match:
        return None

    message = match.group("message")
    failed = FAILED_PATTERN.search(message)
    success = SUCCESS_PATTERN.search(message)

    if not failed and not success:
        return None

    year = default_year or datetime.now().year
    timestamp = datetime.strptime(
        f"{year} {match.group('month')} {match.group('day')} {match.group('time')}",
        "%Y %b %d %H:%M:%S",
    )

    event_match = failed or success
    return AuthEvent(
        timestamp=timestamp,
        host=match.group("host"),
        account=event_match.group("account"),
        source_ip=event_match.group("source_ip"),
        outcome="failure" if failed else "success",
        invalid_user=bool(failed and failed.group("invalid")),
        raw_message=message,
    )


def parse_auth_log_lines(lines: list[str], default_year: int | None = None) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    for line in lines:
        event = parse_auth_log_line(line, default_year=default_year)
        if event:
            events.append(event)
    return sorted(events, key=lambda event: event.timestamp)


def parse_auth_log_file(path: Path, default_year: int | None = None) -> list[AuthEvent]:
    return parse_auth_log_lines(path.read_text(encoding="utf-8").splitlines(), default_year=default_year)


def detect_findings(
    events: list[AuthEvent],
    failure_threshold: int = 3,
    success_window_minutes: int = 30,
) -> list[Finding]:
    failures = [event for event in events if event.outcome == "failure"]
    successes = [event for event in events if event.outcome == "success"]
    findings: list[Finding] = []

    failures_by_ip = defaultdict(list)
    failures_by_account_ip = defaultdict(list)
    invalid_accounts_by_ip = defaultdict(set)

    for event in failures:
        failures_by_ip[event.source_ip].append(event)
        failures_by_account_ip[(event.account, event.source_ip)].append(event)
        if event.invalid_user:
            invalid_accounts_by_ip[event.source_ip].add(event.account)

    for source_ip, ip_failures in sorted(failures_by_ip.items()):
        if len(ip_failures) >= failure_threshold:
            first_seen = min(event.timestamp for event in ip_failures)
            accounts = ", ".join(sorted({event.account for event in ip_failures}))
            findings.append(
                Finding(
                    finding_type="failed_login_spike",
                    timestamp=first_seen,
                    account=accounts,
                    source_ip=source_ip,
                    event_count=len(ip_failures),
                    severity="high",
                    details=f"{len(ip_failures)} failed logins from one source across account(s): {accounts}",
                )
            )

    for (account, source_ip), account_failures in sorted(failures_by_account_ip.items()):
        if len(account_failures) >= failure_threshold:
            first_seen = min(event.timestamp for event in account_failures)
            findings.append(
                Finding(
                    finding_type="repeated_account_failures",
                    timestamp=first_seen,
                    account=account,
                    source_ip=source_ip,
                    event_count=len(account_failures),
                    severity="medium",
                    details=f"{len(account_failures)} failed login attempts for {account} from {source_ip}",
                )
            )

    window = timedelta(minutes=success_window_minutes)
    for success in successes:
        matching_failures = [
            event
            for event in failures
            if event.account == success.account
            and event.source_ip == success.source_ip
            and timedelta(0) <= success.timestamp - event.timestamp <= window
        ]
        if len(matching_failures) >= failure_threshold:
            findings.append(
                Finding(
                    finding_type="success_after_failures",
                    timestamp=success.timestamp,
                    account=success.account,
                    source_ip=success.source_ip,
                    event_count=len(matching_failures) + 1,
                    severity="critical",
                    details=(
                        f"Successful login for {success.account} after "
                        f"{len(matching_failures)} failures within {success_window_minutes} minutes"
                    ),
                )
            )

    for source_ip, accounts in sorted(invalid_accounts_by_ip.items()):
        if accounts:
            findings.append(
                Finding(
                    finding_type="invalid_user_targeting",
                    timestamp=min(event.timestamp for event in failures_by_ip[source_ip]),
                    account=", ".join(sorted(accounts)),
                    source_ip=source_ip,
                    event_count=len(accounts),
                    severity="medium",
                    details=f"Source attempted invalid or unusual account name(s): {', '.join(sorted(accounts))}",
                )
            )

    return sorted(findings, key=lambda finding: (finding.timestamp, finding.finding_type))


def summarize_events(events: list[AuthEvent]) -> dict[str, int]:
    counts = Counter(event.outcome for event in events)
    counts["unique_source_ips"] = len({event.source_ip for event in events})
    counts["unique_accounts"] = len({event.account for event in events})
    return dict(counts)


def write_findings_csv(findings: list[Finding], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "finding_type",
                "timestamp",
                "account",
                "source_ip",
                "event_count",
                "severity",
                "details",
            ],
        )
        writer.writeheader()
        for finding in findings:
            writer.writerow(
                {
                    "finding_type": finding.finding_type,
                    "timestamp": finding.timestamp.isoformat(sep=" "),
                    "account": finding.account,
                    "source_ip": finding.source_ip,
                    "event_count": finding.event_count,
                    "severity": finding.severity,
                    "details": finding.details,
                }
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse sanitized auth logs and export suspicious login findings.")
    parser.add_argument("--input", default="data/sample_auth_logs.txt", help="Path to auth log input file.")
    parser.add_argument("--output", default="outputs/sample_log_summary.csv", help="Path to CSV output file.")
    parser.add_argument("--failure-threshold", type=int, default=3, help="Failures needed to trigger a finding.")
    parser.add_argument("--success-window", type=int, default=30, help="Minutes to look back before a success.")
    parser.add_argument("--year", type=int, default=2026, help="Year to apply to syslog lines that omit a year.")
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    events = parse_auth_log_file(Path(args.input), default_year=args.year)
    findings = detect_findings(
        events,
        failure_threshold=args.failure_threshold,
        success_window_minutes=args.success_window,
    )
    write_findings_csv(findings, Path(args.output))
    summary = summarize_events(events)
    print(f"Parsed {len(events)} authentication events.")
    print(f"Summary: {summary}")
    print(f"Exported {len(findings)} finding(s) to {args.output}")


if __name__ == "__main__":
    main()
