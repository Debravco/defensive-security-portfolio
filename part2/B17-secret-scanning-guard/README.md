# B17 - Implement one current state-of-the-art security solution and evaluate it

## What I implemented
I implemented a small local secret-scanning guard inspired by modern repository push-protection and secret-scanning tools. It scans text files for hardcoded passwords, API keys, GitHub-token-style strings, AWS-key-style strings, and high-entropy tokens.

## Evidence
- `secret_scanner.py` is the implementation.
- `sample_safe.txt` and `sample_unsafe.env` are controlled test inputs.
- `evidence_safe_output.txt` and `evidence_unsafe_output.txt` show evaluation results.

## Evaluation
The scanner correctly distinguishes a safe file from a file containing fake test secrets. This is not a replacement for GitHub Secret Scanning or commercial tools, but it demonstrates the defensive idea of detecting secrets before they are committed or pushed.

## Limitation
The tool uses simple regex and entropy checks, so false positives and false negatives are possible. It is useful as a learning activity and lightweight guard, not as a complete production scanner.
