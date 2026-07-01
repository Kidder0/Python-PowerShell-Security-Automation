# Security Use Cases

## Suspicious Login Detection

The Python and PowerShell login scripts identify repeated failures, unusual account targeting, and successful logins after multiple failures. These patterns are useful for SOC triage around brute-force attempts, password spraying, and account takeover investigation.

## IOC Extraction and Defanging

The IOC extractor finds URLs, domains, IP addresses, emails, and hashes in analyst notes or logs. It creates defanged indicators so they can be safely pasted into tickets, reports, and chat tools.

## Hash Reputation Workflow

`hash_checker.py` demonstrates the structure of a file reputation workflow without calling live APIs. A mock reputation table keeps the project safe to run and avoids API keys or secrets.

## Alert Enrichment

`alert_enrichment.py` maps lab alerts to severity, MITRE ATT&CK techniques, recommended actions, and analyst notes. This mirrors the kind of triage enrichment often performed by SOC analysts.

## Evidence Collection

`evidence_collector.ps1` gathers basic host context, running processes, network connections, and a recent event summary when available. It is intentionally read-only and writes evidence files locally.

## Reporting

`report_generator.py` combines CSV outputs into a Markdown report for escalation, interview discussion, or portfolio screenshots.
