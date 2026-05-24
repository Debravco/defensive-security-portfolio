# B27 - Apply a learned concept in this unit to a real-world application/problem/environment

## Concept applied
I applied secure software development and least-privilege thinking to my own portfolio repository.

## Real-world problem
A public GitHub repository can accidentally expose generated files, secrets, or weak security practices. Even a student portfolio should avoid leaking bytecode caches, local environment files, tokens, or misleading security evidence.

## What I changed
- Added `.gitignore` to block Python cache files, virtual environments, logs, and local `.env` files.
- Removed generated `__pycache__` bytecode files from Git tracking.
- Re-tested the access-control demo with built-in Python unit tests.
- Fixed the B17 secret scanner so it checks single-file inputs correctly.
- Kept the repo hardening evidence separate in B20, while this activity focuses on applying secure-development practice to my own working environment.

## Evidence
- Root `.gitignore` file.
- B19 vulnerability-fix evidence.
- B17 corrected scanner evidence.
- B24 access-control test evidence.

## Reflection
This made the repository cleaner and safer. The main lesson is that defensive cybersecurity is not only about adding tools; it is also about preventing avoidable mistakes in everyday development workflows.
