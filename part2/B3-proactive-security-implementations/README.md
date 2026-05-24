# B3 — Discover 3 proactive security implementations in practice

## Completion status
Completed through the portfolio repository hardening work and review of proactive controls.

## Three proactive implementations

| # | Proactive implementation | What it prevents or detects early | Evidence |
|---|---|---|---|
| 1 | Scheduled CodeQL analysis | Finds code-level security issues before they become harder to fix. | `.github/workflows/codeql.yml` |
| 2 | Dependabot weekly dependency checks | Identifies outdated dependencies and supply-chain risk earlier. | `.github/dependabot.yml` |
| 3 | Secret scanning guard | Detects leaked keys/password-like strings before they are pushed or shared. | `B17-secret-scanning-guard` |

## Reflection
The key difference between proactive and reactive security is timing. These controls are designed to catch issues before an incident occurs, rather than only responding after damage has happened.
