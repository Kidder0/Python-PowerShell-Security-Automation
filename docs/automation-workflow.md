# Automation Workflow

This project demonstrates a practical SOC automation workflow using sanitized lab data.

## Flow

1. Parse authentication logs with `python/log_parser.py`.
2. Extract and defang IOCs with `python/ioc_extractor.py`.
3. Simulate hash reputation checks with `python/hash_checker.py`.
4. Enrich alerts with `python/alert_enrichment.py`.
5. Analyze Windows event exports with the PowerShell scripts.
6. Combine results into `outputs/sample_security_report.md` with `python/report_generator.py`.

## Analyst Workflow Demonstrated

- Identify repeated failed login attempts.
- Detect success-after-failure login patterns.
- Extract IP addresses, URLs, domains, emails, and hashes from notes or logs.
- Defang indicators before sharing them in reports.
- Apply local severity and MITRE ATT&CK mappings to raw alerts.
- Produce CSV and Markdown outputs that can be attached to tickets.

## Data Safety

All inputs are sanitized lab data. IP addresses use RFC documentation ranges, domains use example/test-style domains, and reputation checks are local mock results.
