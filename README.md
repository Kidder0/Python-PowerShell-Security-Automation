# Python/PowerShell Security Automation

Repository target: https://github.com/Kidder0/Python-PowerShell-Security-Automation.git

This is a recruiter-friendly cybersecurity portfolio lab that demonstrates practical SOC automation using Python and PowerShell. All data is sanitized lab data and is safe for beginners to run locally.

## 1. Project Overview

The project automates common SOC and cybersecurity analyst tasks: log parsing, IOC extraction, alert enrichment, suspicious login detection, file hash checking, user account auditing, evidence collection, and Markdown report generation.

## 2. Business Problem

SOC analysts often repeat the same manual tasks during triage: reviewing logs, extracting indicators, checking hashes, summarizing Windows events, documenting evidence, and writing escalation notes. This project shows how scripting can make those workflows faster, more consistent, and easier to hand off.

## 3. Security Automation Use Cases

- Detect repeated failed logins and success-after-failure behavior.
- Extract and defang IPs, domains, URLs, emails, and hashes.
- Simulate safe hash reputation checks with a local mock table.
- Enrich alerts with severity, MITRE ATT&CK mapping, recommended actions, and analyst notes.
- Audit lab account data for stale users, privileged users, missing MFA fields, disabled accounts, and password age issues.
- Collect basic host evidence in a read-only way.
- Generate analyst-ready CSV and Markdown reports.

## 4. Tools and Technologies

- Python for parsing, enrichment, reporting, tests, and CSV automation.
- PowerShell for Windows event analysis, account auditing, and host evidence collection.
- CSV/JSON-style structured data workflows for repeatable analysis.
- Regex for authentication log parsing and IOC extraction.
- Windows Event Logs and exported Windows Security event CSV samples.
- Hash reputation workflow using a local mock lookup table with no required API keys.

## 5. Repository Structure

```text
README.md
python/
  log_parser.py
  ioc_extractor.py
  hash_checker.py
  alert_enrichment.py
  report_generator.py
powershell/
  suspicious_login_audit.ps1
  user_account_audit.ps1
  evidence_collector.ps1
  windows_event_summary.ps1
data/
  sample_auth_logs.txt
  sample_windows_events.csv
  sample_alerts.csv
  sample_iocs.txt
  sample_hashes.txt
  sample_user_accounts.csv
outputs/
  README.md
  sample_log_summary.csv
  sample_ioc_report.csv
  sample_hash_report.csv
  sample_enriched_alerts.csv
  sample_security_report.md
docs/
  automation-workflow.md
  script-usage-guide.md
  security-use-cases.md
  limitations-and-safe-use.md
tests/
  test_ioc_extractor.py
  test_log_parser.py
requirements.txt
.gitignore
```

## 6. How to Run Python Scripts

```powershell
python -m pip install -r requirements.txt
python -m pytest
python python/log_parser.py --input data/sample_auth_logs.txt --output outputs/sample_log_summary.csv
python python/ioc_extractor.py --input data/sample_iocs.txt --output outputs/sample_ioc_report.csv
python python/hash_checker.py --input data/sample_hashes.txt --output outputs/sample_hash_report.csv
python python/alert_enrichment.py --input data/sample_alerts.csv --output outputs/sample_enriched_alerts.csv
python python/report_generator.py --output outputs/sample_security_report.md
```

## 7. How to Run PowerShell Scripts

```powershell
powershell -ExecutionPolicy Bypass -File powershell/suspicious_login_audit.ps1
powershell -ExecutionPolicy Bypass -File powershell/windows_event_summary.ps1
powershell -ExecutionPolicy Bypass -File powershell/user_account_audit.ps1
powershell -ExecutionPolicy Bypass -File powershell/evidence_collector.ps1
```

The event and account audit scripts use sanitized CSV files in `data/`. The evidence collector reads local host information and saves machine-specific files under `outputs/evidence/`, which is ignored by Git.

## 8. Sample Inputs and Outputs

| Input | Script | Output |
| --- | --- | --- |
| `data/sample_auth_logs.txt` | `python/log_parser.py` | `outputs/sample_log_summary.csv` |
| `data/sample_iocs.txt` | `python/ioc_extractor.py` | `outputs/sample_ioc_report.csv` |
| `data/sample_hashes.txt` | `python/hash_checker.py` | `outputs/sample_hash_report.csv` |
| `data/sample_alerts.csv` | `python/alert_enrichment.py` | `outputs/sample_enriched_alerts.csv` |
| `data/sample_windows_events.csv` | `powershell/suspicious_login_audit.ps1` | `outputs/sample_windows_login_findings.csv` |
| `data/sample_user_accounts.csv` | `powershell/user_account_audit.ps1` | `outputs/sample_user_account_audit.csv` |

Example authentication finding:

| finding_type | account | source_ip | severity |
| --- | --- | --- | --- |
| success_after_failures | jdoe | 198.51.100.44 | critical |

Example IOC output:

| indicator_type | defanged_indicator |
| --- | --- |
| url | `hxxp[:]//login-security[.]example[.]com/session?id=labcase` |
| ip | `203[.]0[.]113[.]25` |

## 9. Security Workflow Demonstrated

1. Review authentication and Windows event activity.
2. Detect repeated failures, unusual accounts, and success-after-failure behavior.
3. Extract and defang IOCs from analyst notes.
4. Check hashes using a safe local reputation table.
5. Enrich alerts with severity, MITRE ATT&CK mapping, recommended action, and analyst notes.
6. Generate CSV evidence and a Markdown report for escalation.

## 10. Evidence and Screenshots to Add

- Terminal screenshot of `python -m pytest` passing.
- Terminal screenshots showing each Python script generating output.
- PowerShell screenshot of `suspicious_login_audit.ps1` and `windows_event_summary.ps1`.
- Screenshot of `outputs/sample_security_report.md` rendered in GitHub.
- Optional screenshot of `outputs/evidence/` after running `evidence_collector.ps1` locally.

## 11. Resume Bullets

- Developed Python and PowerShell security automation scripts to parse logs, extract IOCs, enrich alerts, and generate analyst-ready reports.
- Automated suspicious login detection using authentication logs and Windows event data to identify failed login spikes and successful login-after-failure patterns.
- Built IOC extraction and defanging workflows for safe phishing and incident response documentation.
- Simulated hash reputation checks with a local mock lookup table to demonstrate safe malware triage workflow design.
- Created automated Markdown and CSV reports to support SOC triage, evidence collection, and escalation.
- Built pytest coverage for core IOC extraction and authentication log parsing logic.

## 12. Interview Explanation

I built this project to show how I can automate repetitive SOC tasks. The scripts parse logs, extract indicators, enrich alerts, detect suspicious login behavior, collect safe evidence, and generate reports. This shows I understand both security workflows and practical scripting.

## 13. Limitations and Safe Use Disclaimer

This repository is a lab project. It does not include real credentials, tokens, internal hostnames, private IP addresses, customer data, or sensitive logs. It does not claim production deployment. Hash reputation is simulated locally and live API keys are intentionally excluded. Adapt any script to organizational policy, logging rules, legal requirements, and approved tooling before using similar automation in a real environment.
