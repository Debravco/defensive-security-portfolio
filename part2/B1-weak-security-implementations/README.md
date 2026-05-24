# B1 — Discover 5 unique weak/vulnerable security implementations

## Completion status
Completed as a defensive review of real implementations encountered while preparing this portfolio. The examples focus on weak security design patterns and repository/process weaknesses, not exploitation.

## Five weak/vulnerable implementations discovered

| # | Weak/vulnerable implementation | Why it is weak | Defensive improvement |
|---|---|---|---|
| 1 | Secret scanner initially returned `PASS` for a direct file path containing fake demo secrets | The tool only recursively scanned directories properly; when a file path was passed directly, it missed the contents. This created a false sense of security. | Fixed scanner path handling and added evidence showing the unsafe file is now detected. |
| 2 | Generated `__pycache__` files were accidentally committed | Build/runtime artifacts make a repository messy, can reveal environment details, and show weak repository hygiene. | Removed `__pycache__` from Git and added `.gitignore`. |
| 3 | The repository originally had no `SECURITY.md` reporting policy | If a vulnerability is found, there is no clear responsible disclosure path. | Added `SECURITY.md`. |
| 4 | The repository originally had no automated code/security scanning workflow | Manual review alone can miss issues and gives no repeatable check after changes. | Added CodeQL workflow under `.github/workflows/codeql.yml`. |
| 5 | The first access-control test evidence tried to use `pytest`, which was not available in the Codespace | Evidence depending on missing tooling is less reproducible. | Replaced evidence with Python built-in `unittest`, which runs without extra package installation. |

## Evidence
- Commit `9a38dea`: first Part 2 evidence batch.
- Commit `ee702de`: false-negative fix, `.gitignore`, `SECURITY.md`, CodeQL/Dependabot evidence, and reproducible test evidence.
- Related folders: `B17-secret-scanning-guard`, `B19-vulnerability-fix`, `B20-github-security-hardening`, `B24-access-control`.

## Reflection
This activity shows that weak security can appear in small implementation details, not only major vulnerabilities. A tool that reports `PASS` incorrectly can be worse than having no tool, because it encourages misplaced trust.
