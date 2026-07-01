#!/usr/bin/env python3
"""Generate a Markdown security report from lab automation outputs."""

from __future__ import annotations

import argparse
import csv
from collections import Counter
from datetime import datetime
from pathlib import Path


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as csv_file:
        return list(csv.DictReader(csv_file))


def markdown_table(rows: list[dict[str, str]], columns: list[str], max_rows: int = 8) -> str:
    if not rows:
        return "_No rows available._"

    header = "| " + " | ".join(columns) + " |"
    separator = "| " + " | ".join(["---"] * len(columns)) + " |"
    body = []
    for row in rows[:max_rows]:
        body.append("| " + " | ".join(str(row.get(column, "")).replace("\n", " ") for column in columns) + " |")
    if len(rows) > max_rows:
        body.append(f"| ... | Showing {max_rows} of {len(rows)} rows |  |")
    return "\n".join([header, separator, *body])


def severity_counts(rows: list[dict[str, str]], field_name: str = "severity") -> str:
    if not rows:
        return "No findings were available."
    counts = Counter(row.get(field_name, "unknown").lower() for row in rows)
    return ", ".join(f"{severity}: {count}" for severity, count in sorted(counts.items()))


def build_report(
    log_rows: list[dict[str, str]],
    ioc_rows: list[dict[str, str]],
    hash_rows: list[dict[str, str]],
    alert_rows: list[dict[str, str]],
) -> str:
    malicious_hashes = [row for row in hash_rows if row.get("verdict") == "malicious"]
    suspicious_logins = [row for row in log_rows if row.get("severity") in {"high", "critical"}]
    critical_alerts = [row for row in alert_rows if row.get("Severity") == "critical"]

    return f"""# Sample Security Automation Report

Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

## Executive Summary

This lab report combines sanitized authentication log findings, extracted indicators of compromise, local mock hash reputation results, and enriched security alerts. The workflow demonstrates how Python and PowerShell automation can reduce repetitive SOC triage work while keeping sensitive data out of the repository.

## Key Findings

- Authentication findings: {len(log_rows)} total ({severity_counts(log_rows)}).
- Suspicious login findings rated high or critical: {len(suspicious_logins)}.
- Extracted IOCs: {len(ioc_rows)} total.
- Malicious hashes from local mock reputation: {len(malicious_hashes)}.
- Critical enriched alerts: {len(critical_alerts)}.

## Recommended Actions

- Validate successful-login-after-failure patterns with user and MFA context.
- Defang IOCs before adding them to tickets, reports, or chat messages.
- Treat mock malicious hash results as demonstration data, not production intelligence.
- Use the enriched alert mapping as triage guidance and confirm with real telemetry in approved tools.

## Authentication Findings

{markdown_table(log_rows, ["finding_type", "timestamp", "account", "source_ip", "severity"])}

## IOC Extraction Summary

{markdown_table(ioc_rows, ["indicator_type", "defanged_indicator", "line_number"])}

## Hash Reputation Summary

{markdown_table(hash_rows, ["hash_type", "verdict", "confidence", "malware_family", "recommended_action"])}

## Enriched Alert Summary

{markdown_table(alert_rows, ["AlertID", "Category", "Severity", "MITRETechnique", "RecommendedAction"])}

## Analyst Notes

All records in this report are sanitized lab data. The scripts do not call live reputation services, do not include real customer logs, and should be adapted to local policy before any production use.
"""


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Generate a Markdown report from lab automation outputs.")
    parser.add_argument("--log-findings", default="outputs/sample_log_summary.csv")
    parser.add_argument("--ioc-report", default="outputs/sample_ioc_report.csv")
    parser.add_argument("--hash-report", default="outputs/sample_hash_report.csv")
    parser.add_argument("--alert-report", default="outputs/sample_enriched_alerts.csv")
    parser.add_argument("--output", default="outputs/sample_security_report.md")
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    report = build_report(
        log_rows=read_csv_rows(Path(args.log_findings)),
        ioc_rows=read_csv_rows(Path(args.ioc_report)),
        hash_rows=read_csv_rows(Path(args.hash_report)),
        alert_rows=read_csv_rows(Path(args.alert_report)),
    )
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report, encoding="utf-8")
    print(f"Generated Markdown report: {args.output}")


if __name__ == "__main__":
    main()
