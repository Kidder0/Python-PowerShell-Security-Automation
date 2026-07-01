#!/usr/bin/env python3
"""Enrich sanitized lab alerts with severity, MITRE mapping, and response guidance."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


ENRICHMENT_RULES = [
    {
        "keywords": ["suspicious login", "failed login", "brute force"],
        "severity": "high",
        "mitre_technique": "T1110 - Brute Force",
        "recommended_action": "Review source IP, validate user activity, and consider password reset/MFA review.",
    },
    {
        "keywords": ["phishing", "credential"],
        "severity": "high",
        "mitre_technique": "T1566 - Phishing",
        "recommended_action": "Defang indicators, review mailbox telemetry, and search for related recipients.",
    },
    {
        "keywords": ["malware", "hash"],
        "severity": "critical",
        "mitre_technique": "T1204 - User Execution",
        "recommended_action": "Check endpoint telemetry, quarantine only through approved tools, and preserve evidence.",
    },
    {
        "keywords": ["powershell", "script"],
        "severity": "medium",
        "mitre_technique": "T1059.001 - PowerShell",
        "recommended_action": "Review command line, parent process, signer, encoded content, and user context.",
    },
    {
        "keywords": ["privilege", "admin", "account"],
        "severity": "medium",
        "mitre_technique": "T1078 - Valid Accounts",
        "recommended_action": "Validate change ticket, account owner, group membership, and recent login activity.",
    },
]


DEFAULT_ENRICHMENT = {
    "severity": "low",
    "mitre_technique": "Triage Required",
    "recommended_action": "Collect additional context and tune enrichment rules if this alert type repeats.",
}


def enrich_alert(alert: dict[str, str]) -> dict[str, str]:
    searchable = " ".join(
        [
            alert.get("Category", ""),
            alert.get("Title", ""),
            alert.get("Description", ""),
            alert.get("Indicator", ""),
        ]
    ).lower()

    enrichment = DEFAULT_ENRICHMENT
    for rule in ENRICHMENT_RULES:
        if any(keyword in searchable for keyword in rule["keywords"]):
            enrichment = rule
            break

    enriched = dict(alert)
    enriched.update(
        {
            "Severity": enrichment["severity"],
            "MITRETechnique": enrichment["mitre_technique"],
            "RecommendedAction": enrichment["recommended_action"],
            "AnalystNotes": "Lab enrichment only; validate with endpoint, identity, and network context.",
        }
    )
    return enriched


def load_alerts(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as csv_file:
        return list(csv.DictReader(csv_file))


def write_enriched_alerts(alerts: list[dict[str, str]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if not alerts:
        return

    fieldnames = list(alerts[0].keys())
    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(alerts)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Enrich sanitized security alerts for SOC triage practice.")
    parser.add_argument("--input", default="data/sample_alerts.csv", help="Path to sample alerts CSV.")
    parser.add_argument("--output", default="outputs/sample_enriched_alerts.csv", help="Path to CSV output file.")
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    alerts = load_alerts(Path(args.input))
    enriched_alerts = [enrich_alert(alert) for alert in alerts]
    write_enriched_alerts(enriched_alerts, Path(args.output))
    print(f"Enriched {len(enriched_alerts)} alert(s). Output: {args.output}")


if __name__ == "__main__":
    main()
