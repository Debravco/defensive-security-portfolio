# B17 - Implement a current state-of-the-art style security solution and evaluate it

## What I implemented
I implemented a small local secret-scanning guard inspired by modern repository push-protection and secret-scanning tools. It scans text files for hardcoded passwords, API keys, GitHub-token-style strings, AWS-key-style strings, and high-entropy tokens.

## Evidence
- `secret_scanner.py` is the implementation.
- `sample_safe.txt` and `sample_unsafe.env` are controlled test inputs.
- `evidence_output.txt` shows evaluation results.

## Evaluation
The scanner correctly distinguishes a safe file from a file containing fake test secrets. It is not a replacement for GitHub Secret Scanning or commercial tools, but it demonstrates the core defensive idea: detecting secrets before they are committed or pushed.
