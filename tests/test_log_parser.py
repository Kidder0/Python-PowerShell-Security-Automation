import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "python"))

from log_parser import detect_findings, parse_auth_log_lines


def test_parse_auth_log_lines_normalizes_failures_and_successes():
    lines = [
        "Jan 15 08:17:31 lab-linux-01 sshd[2213]: Failed password for jdoe from 198.51.100.44 port 52001 ssh2",
        "Jan 15 08:19:12 lab-linux-01 sshd[2216]: Accepted password for jdoe from 198.51.100.44 port 52004 ssh2",
    ]

    events = parse_auth_log_lines(lines, default_year=2026)

    assert len(events) == 2
    assert events[0].outcome == "failure"
    assert events[1].outcome == "success"
    assert events[0].account == "jdoe"
    assert events[0].source_ip == "198.51.100.44"


def test_detect_findings_flags_spikes_and_success_after_failures():
    lines = [
        "Jan 15 08:17:31 lab-linux-01 sshd[2213]: Failed password for jdoe from 198.51.100.44 port 52001 ssh2",
        "Jan 15 08:18:02 lab-linux-01 sshd[2214]: Failed password for jdoe from 198.51.100.44 port 52002 ssh2",
        "Jan 15 08:18:40 lab-linux-01 sshd[2215]: Failed password for jdoe from 198.51.100.44 port 52003 ssh2",
        "Jan 15 08:19:12 lab-linux-01 sshd[2216]: Accepted password for jdoe from 198.51.100.44 port 52004 ssh2",
    ]

    events = parse_auth_log_lines(lines, default_year=2026)
    findings = detect_findings(events, failure_threshold=3, success_window_minutes=30)
    finding_types = {finding.finding_type for finding in findings}

    assert "failed_login_spike" in finding_types
    assert "repeated_account_failures" in finding_types
    assert "success_after_failures" in finding_types
