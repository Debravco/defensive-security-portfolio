"""Threat intelligence IOC matching module."""
from __future__ import annotations

import csv
import json
import sys
from pathlib import Path


def load_iocs(path: Path):
    iocs = []
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            iocs.append(row)
    return iocs


def match_logs(iocs, logs_path: Path):
    matches = []
    for line_no, line in enumerate(logs_path.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        event = json.loads(line)
        blob = json.dumps(event).lower()
        for ioc in iocs:
            value = ioc["value"].lower()
            if value in blob:
                matches.append({
                    "line": line_no,
                    "ioc": ioc["value"],
                    "type": ioc["type"],
                    "threat": ioc["threat"],
                    "event": event,
                })
    return matches


def main() -> int:
    ioc_file = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sample_iocs.csv")
    log_file = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("sample_logs.jsonl")
    matches = match_logs(load_iocs(ioc_file), log_file)
    print(f"IOC matches: {len(matches)}")
    for match in matches:
        print(json.dumps(match, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
