"""Simple IDS test harness using JSON-lines events."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path


def load_events(path: Path):
    for line in path.read_text().splitlines():
        if line.strip():
            yield json.loads(line)


def detect(events):
    alerts = []
    failed_logins = defaultdict(int)
    touched_ports = defaultdict(set)

    for event in events:
        src = event.get("src_ip", "unknown")
        kind = event.get("event")
        if kind == "login_failed":
            failed_logins[src] += 1
            if failed_logins[src] >= 4:
                alerts.append({"type": "possible_bruteforce", "src_ip": src, "count": failed_logins[src]})
        if kind == "connection":
            touched_ports[src].add(event.get("dst_port"))
            if len(touched_ports[src]) >= 5:
                alerts.append({"type": "possible_port_scan", "src_ip": src, "ports": sorted(touched_ports[src])})
        if "sqlmap" in event.get("user_agent", "").lower():
            alerts.append({"type": "web_attack_tool_user_agent", "src_ip": src, "tool": "sqlmap"})
    return alerts


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sample_events.jsonl")
    alerts = detect(load_events(path))
    print(f"Events analysed: {sum(1 for _ in load_events(path))}")
    print(f"Alerts generated: {len(alerts)}")
    for alert in alerts:
        print(json.dumps(alert, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
