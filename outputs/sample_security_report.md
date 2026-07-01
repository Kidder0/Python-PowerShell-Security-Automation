# Sample Security Automation Report

Generated: 2026-07-01 10:50:05

## Executive Summary

This lab report combines sanitized authentication log findings, extracted indicators of compromise, local mock hash reputation results, and enriched security alerts. The workflow demonstrates how Python and PowerShell automation can reduce repetitive SOC triage work while keeping sensitive data out of the repository.

## Key Findings

- Authentication findings: 8 total (critical: 1, high: 3, medium: 4).
- Suspicious login findings rated high or critical: 4.
- Extracted IOCs: 8 total.
- Malicious hashes from local mock reputation: 2.
- Critical enriched alerts: 1.

## Recommended Actions

- Validate successful-login-after-failure patterns with user and MFA context.
- Defang IOCs before adding them to tickets, reports, or chat messages.
- Treat mock malicious hash results as demonstration data, not production intelligence.
- Use the enriched alert mapping as triage guidance and confirm with real telemetry in approved tools.

## Authentication Findings

| finding_type | timestamp | account | source_ip | severity |
| --- | --- | --- | --- | --- |
| failed_login_spike | 2026-01-15 08:12:11 | admin, oracle | 203.0.113.25 | high |
| invalid_user_targeting | 2026-01-15 08:12:11 | admin, oracle | 203.0.113.25 | medium |
| failed_login_spike | 2026-01-15 08:17:31 | jdoe | 198.51.100.44 | high |
| repeated_account_failures | 2026-01-15 08:17:31 | jdoe | 198.51.100.44 | medium |
| success_after_failures | 2026-01-15 08:19:12 | jdoe | 198.51.100.44 | critical |
| failed_login_spike | 2026-01-15 09:22:10 | svc-backup | 203.0.113.77 | high |
| repeated_account_failures | 2026-01-15 09:22:10 | svc-backup | 203.0.113.77 | medium |
| invalid_user_targeting | 2026-01-15 10:05:05 | test | 198.51.100.88 | medium |

## IOC Extraction Summary

| indicator_type | defanged_indicator | line_number |
| --- | --- | --- |
| email | support-alert[@]example[.]com | 3 |
| url | hxxp[:]//login-security[.]example[.]com/session?id=labcase | 4 |
| url | hxxps[:]//198[.]51[.]100[.]88/update[.]exe | 5 |
| domain | downloads[.]example[.]net | 6 |
| ip | 203[.]0[.]113[.]25 | 7 |
| hash | 44d88612fea8a8f36de82e1278abb02f | 8 |
| hash | 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f | 9 |
| email | soc-triage[@]example[.]org | 10 |

## Hash Reputation Summary

| hash_type | verdict | confidence | malware_family | recommended_action |
| --- | --- | --- | --- | --- |
| MD5 | clean | high |  | Document as known benign empty-file hash in this lab. |
| MD5 | malicious | high | EICAR-Test-File | Isolate host in a real workflow; in this lab, record the detection only. |
| SHA256 | malicious | high | EICAR-Test-File | Escalate for malware triage in a real workflow; do not execute samples. |
| SHA256 | clean | high |  | Document as known benign empty-content SHA256 hash in this lab. |
| MD5 | suspicious | medium |  | Review file path, signer, host timeline, and related alerts. |
| SHA256 | unknown | low |  | Treat as unknown; collect file metadata and submit through approved tooling. |

## Enriched Alert Summary

| AlertID | Category | Severity | MITRETechnique | RecommendedAction |
| --- | --- | --- | --- | --- |
| ALERT-001 | Suspicious Login | high | T1110 - Brute Force | Review source IP, validate user activity, and consider password reset/MFA review. |
| ALERT-002 | Phishing | high | T1566 - Phishing | Defang indicators, review mailbox telemetry, and search for related recipients. |
| ALERT-003 | Malware Hash | critical | T1204 - User Execution | Check endpoint telemetry, quarantine only through approved tools, and preserve evidence. |
| ALERT-004 | PowerShell | medium | T1059.001 - PowerShell | Review command line, parent process, signer, encoded content, and user context. |
| ALERT-005 | Privilege Change | medium | T1078 - Valid Accounts | Validate change ticket, account owner, group membership, and recent login activity. |

## Analyst Notes

All records in this report are sanitized lab data. The scripts do not call live reputation services, do not include real customer logs, and should be adapted to local policy before any production use.
