#!/usr/bin/env python3
"""Extract and safely defang indicators of compromise from lab text files."""

from __future__ import annotations

import argparse
import csv
import re
from dataclasses import dataclass
from pathlib import Path


URL_PATTERN = re.compile(r"https?://[^\s<>'\"]+", re.IGNORECASE)
EMAIL_PATTERN = re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}(?![\w.-])")
HASH_PATTERN = re.compile(r"(?<![A-Fa-f0-9])(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])")
IP_PATTERN = re.compile(
    r"(?<![\d.])"
    r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
    r"(?![\d.])"
)
DOMAIN_PATTERN = re.compile(r"(?<![@\w.-])(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}(?![\w.-])")


@dataclass(frozen=True)
class IOC:
    indicator_type: str
    indicator: str
    defanged_indicator: str
    source: str
    line_number: int


def strip_trailing_punctuation(value: str) -> str:
    return value.rstrip(".,;:)]}")


def defang_indicator(indicator_type: str, value: str) -> str:
    if indicator_type == "url":
        defanged = value
        defanged = re.sub(r"^https://", "hxxps[:]//", defanged, flags=re.IGNORECASE)
        defanged = re.sub(r"^http://", "hxxp[:]//", defanged, flags=re.IGNORECASE)
        return defanged.replace(".", "[.]")

    if indicator_type == "email":
        local_part, domain = value.split("@", 1)
        return f"{local_part}[@]{domain.replace('.', '[.]')}"

    if indicator_type in {"ip", "domain"}:
        return value.replace(".", "[.]")

    return value


def line_number_for_position(text: str, position: int) -> int:
    return text.count("\n", 0, position) + 1


def span_contains(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(span_start <= start and end <= span_end for span_start, span_end in spans)


def extract_iocs_from_text(text: str, source: str = "inline") -> list[IOC]:
    iocs: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    url_spans: list[tuple[int, int]] = []
    email_spans: list[tuple[int, int]] = []

    def add_ioc(indicator_type: str, raw_value: str, start: int) -> None:
        value = strip_trailing_punctuation(raw_value)
        key = (indicator_type, value.lower())
        if not value or key in seen:
            return
        seen.add(key)
        iocs.append(
            IOC(
                indicator_type=indicator_type,
                indicator=value,
                defanged_indicator=defang_indicator(indicator_type, value),
                source=source,
                line_number=line_number_for_position(text, start),
            )
        )

    for match in URL_PATTERN.finditer(text):
        value = strip_trailing_punctuation(match.group(0))
        url_spans.append((match.start(), match.start() + len(value)))
        add_ioc("url", value, match.start())

    for match in EMAIL_PATTERN.finditer(text):
        email_spans.append(match.span())
        add_ioc("email", match.group(0), match.start())

    for match in HASH_PATTERN.finditer(text):
        add_ioc("hash", match.group(0), match.start())

    protected_spans = url_spans + email_spans
    for match in IP_PATTERN.finditer(text):
        if span_contains(protected_spans, match.start(), match.end()):
            continue
        add_ioc("ip", match.group(0), match.start())

    for match in DOMAIN_PATTERN.finditer(text):
        if span_contains(protected_spans, match.start(), match.end()):
            continue
        add_ioc("domain", match.group(0), match.start())

    return sorted(iocs, key=lambda ioc: (ioc.line_number, ioc.indicator_type, ioc.indicator.lower()))


def extract_iocs_from_file(path: Path) -> list[IOC]:
    return extract_iocs_from_text(path.read_text(encoding="utf-8"), source=str(path))


def write_ioc_report(iocs: list[IOC], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=["indicator_type", "indicator", "defanged_indicator", "source", "line_number"],
        )
        writer.writeheader()
        for ioc in iocs:
            writer.writerow(
                {
                    "indicator_type": ioc.indicator_type,
                    "indicator": ioc.indicator,
                    "defanged_indicator": ioc.defanged_indicator,
                    "source": ioc.source,
                    "line_number": ioc.line_number,
                }
            )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract and defang IOCs from sanitized lab files.")
    parser.add_argument("--input", default="data/sample_iocs.txt", help="Path to text input file.")
    parser.add_argument("--output", default="outputs/sample_ioc_report.csv", help="Path to CSV output file.")
    return parser


def main() -> None:
    args = build_arg_parser().parse_args()
    iocs = extract_iocs_from_file(Path(args.input))
    write_ioc_report(iocs, Path(args.output))
    print(f"Extracted {len(iocs)} IOC(s) to {args.output}")


if __name__ == "__main__":
    main()
