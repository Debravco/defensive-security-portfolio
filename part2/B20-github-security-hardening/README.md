# B20 - Enhance the security of a GitHub project

## What I enhanced
I enhanced this GitHub portfolio project by adding basic repository security hardening files:

- Root `SECURITY.md` for vulnerability reporting and secret-handling rules.
- `.github/dependabot.yml` for weekly dependency and GitHub Actions update checks.
- `.github/workflows/codeql.yml` for GitHub CodeQL code scanning on Python files.
- `requirements.txt` so dependency scanning has a Python dependency manifest to inspect.

## Manual GitHub settings to screenshot
After pushing, I should take screenshots of:
1. The new `SECURITY.md` visible in GitHub.
2. The Actions tab showing the CodeQL workflow.
3. The Security / Code security page if available.
4. Dependabot alerts/version update page if available.

## Reflection
This improves a software project before a known incident occurs. The controls are preventive and detective: dependency updates reduce exposure to known vulnerabilities, CodeQL finds code issues, and the security policy improves reporting and handling.
