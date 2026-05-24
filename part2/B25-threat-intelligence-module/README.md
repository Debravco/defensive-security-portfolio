# B25 - Design and implement a threat intelligence module

## What I implemented
I implemented a small threat-intelligence module that loads indicators of compromise (IOCs) from a CSV file and checks JSON event logs for matching IP addresses, domains, or hashes.

## Evidence
- `threat_intel.py` is the module.
- `sample_iocs.csv` is a controlled sample feed.
- `sample_logs.jsonl` is controlled event data.
- `evidence_output.txt` contains output from running the module.

## Reflection
Threat intelligence is useful when it is operationalised. A list of IOCs by itself is not enough; it needs to be matched against logs and turned into an investigation or blocking action. This module demonstrates that workflow at small scale.
