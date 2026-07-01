# Script Usage Guide

Run commands from the repository root.

## Python

```powershell
python -m pytest
python python/log_parser.py --input data/sample_auth_logs.txt --output outputs/sample_log_summary.csv
python python/ioc_extractor.py --input data/sample_iocs.txt --output outputs/sample_ioc_report.csv
python python/hash_checker.py --input data/sample_hashes.txt --output outputs/sample_hash_report.csv
python python/alert_enrichment.py --input data/sample_alerts.csv --output outputs/sample_enriched_alerts.csv
python python/report_generator.py --output outputs/sample_security_report.md
```

## PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File powershell/suspicious_login_audit.ps1
powershell -ExecutionPolicy Bypass -File powershell/windows_event_summary.ps1
powershell -ExecutionPolicy Bypass -File powershell/user_account_audit.ps1
powershell -ExecutionPolicy Bypass -File powershell/evidence_collector.ps1
```

PowerShell scripts default to sanitized sample inputs under `data/` and write CSV outputs under `outputs/`.

## Custom Inputs

Each script accepts basic input/output arguments. Example:

```powershell
python python/log_parser.py --input data/sample_auth_logs.txt --output outputs/custom_log_summary.csv --failure-threshold 4
powershell -ExecutionPolicy Bypass -File powershell/windows_event_summary.ps1 -InputPath data/sample_windows_events.csv -OutputPath outputs/custom_windows_summary.csv
```
