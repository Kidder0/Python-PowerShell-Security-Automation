# Limitations and Safe Use

## Lab-Only Data

This repository uses sanitized lab data only. It does not contain real credentials, tokens, internal hostnames, private IP addresses, client data, or sensitive logs.

## No Production Claims

The project demonstrates practical security automation patterns, but it does not claim that these scripts were deployed in production.

## Mock Reputation

Hash reputation results are simulated locally. Real environments should use approved tooling, documented API key handling, rate limiting, logging, and legal/compliance review.

## Detection Limits

The detections are intentionally simple so beginners can read the code. Production detections should include richer context such as MFA results, identity provider logs, endpoint telemetry, geolocation, device posture, and baselines.

## Safe Execution

The PowerShell scripts are read-only. The evidence collector writes files under `outputs/evidence/` and does not change accounts, services, firewall settings, registry keys, or event logs.
