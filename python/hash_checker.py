#!/usr/bin/env python3
"""Simulate hash reputation checks using a local mock table."""

from __future__ import annotations

import argparse
import csv
from pathlib import Path


MOCK_REPUTATION = {
    "d41d8cd98f00b204e9800998ecf8427e": {
        "verdict": "clean",
        "confidence": "high",
        "malware_family": "",
        "recommended_action": "Document as known benign empty-file hash in this lab.",
    },
    "44d88612fea8a8f36de82e1278abb02f": {
        "verdict": "malicious",
        "confidence": "high",
        "malware_family": "EICAR-Test-File",
        "recommended_action": "Isolate host in a real workflow; in this lab, record the detection only.",
    },
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": {
        "verdict": "malicious",
        "confidence": "high",
        "malware_family": "EICAR-Test-File",
        "recommended_action": "Escalate for malware triage in a real workflow; do not execute samples.",
    },
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": {
        "verdict": "clean",
        "confidence": "high",
        "malware_family": "",
        "recommended_action": "Document as known benign empty-content SHA256 hash in this lab.",
    },
    "5d41402abc4b2a76b9719d911017c592": {
        "verdict": "suspicious",
        "confidence": "medium",
        "malware_family": "",
        "recommended_action": "Review file path, signer, host timeline, and related alerts.",
    },
}


def detect_hash_type(file_hash: str) -> str:
    length = len(file_hash)
    if length == 32:
        return "MD5"
    if length == 40:
        return "SHA1"
    if length == 64:
        return "SHA256"
    return "Unknown"


def load_hashes(path: Path) -> list[str]:
    hashes: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        value = line.strip()
        if value and not value.startswith("#"):
            hashes.append(value)
    return hashes


def check_hash(file_hash: str) -> dict[str, str]:
    normalized = file_hash.lower()
    reputation = MOCK_REPUTATION.get(
        normalized,
        {
            "verdict": "unknown",
            "confidence": "low",
            "malware_family": "",
            "recommended_action": "Treat as unknown; collect file metadata and submit through approved tooling.",
        },
    )
    return {
        "hash": file_hash,
        "hash_type": detect_hash_type(file_hash),
        "verdict": reputation["verdict"],
        "confidence": reputation["confidence"],
        "malware_family": reputation["malware_family"],
        "recommended_action": reputation["recommended_action"],
        "source": "local_mock_reputation_table",
    }


def write_hash_report(rows: list[dict[str, str]], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=[
                "hash",
                "hash_type",
                "verdict",
                "confidence",
                "malware_family",
                "recommended_action",
                "source",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Simulate file hash reputation checks without live API calls.")
    parser.add_argument("--input", default="data/sample_hashes.txt", help="Path to hash list.")
    parser.add_argument("--output", default="outputs/sample_hash_report.csv", help="Path to CSV output file.")
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    hashes = load_hashes(Path(args.input))
    rows = [check_hash(file_hash) for file_hash in hashes]
    write_hash_report(rows, Path(args.output))
    print(f"Checked {len(rows)} hash(es) with the local mock table. Output: {args.output}")


if __name__ == "__main__":
    main()
