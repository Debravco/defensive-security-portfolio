# B23 - Test an intrusion detection system and discuss effectiveness

## What I tested
I tested a small intrusion-detection prototype against a controlled event log. The IDS detects three behaviours:

1. Repeated failed logins from the same source IP.
2. Multiple destination ports contacted by the same source IP.
3. Web requests with a known attack-tool user-agent.

## Evidence
- `simple_ids.py` is the IDS test harness.
- `sample_events.jsonl` is the controlled test data.
- `evidence_output.txt` contains the run output.

## Effectiveness discussion
The IDS detects obvious brute-force, scan-like, and tool-signature behaviours in the sample log. Its main limitation is that it is rule-based: it can miss slow attacks, distributed attacks, and attacks that avoid the simple thresholds. This shows why production IDS tools need richer rules, tuning, baselining, and human review.
