# Outputs

This folder contains generated examples from sanitized lab data.

Tracked sample outputs:

- `sample_log_summary.csv`
- `sample_ioc_report.csv`
- `sample_hash_report.csv`
- `sample_enriched_alerts.csv`
- `sample_security_report.md`
- `sample_windows_login_findings.csv`
- `sample_windows_event_summary.csv`
- `sample_user_account_audit.csv`

The `outputs/evidence/` folder is ignored by Git because host evidence is machine-specific.
Run `powershell/evidence_collector.ps1` locally to create fresh evidence files for screenshots.
