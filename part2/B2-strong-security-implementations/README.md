# B2 — Discover 5 unique strong security implementations

## Completion status
Completed through a review of practical defensive controls implemented or observed during the Part 2 portfolio work.

## Five strong security implementations

| # | Strong implementation | Why it is strong | Evidence location |
|---|---|---|---|
| 1 | `SECURITY.md` vulnerability reporting policy | Gives a clear channel and expectation for responsible disclosure. | Root `SECURITY.md`, `B20-github-security-hardening` |
| 2 | CodeQL code scanning workflow | Provides automated static analysis after pushes or on a schedule. | `.github/workflows/codeql.yml` |
| 3 | Dependabot configuration | Periodically checks dependencies and can create update pull requests. | `.github/dependabot.yml` |
| 4 | Secret scanning guard | Detects common hardcoded secret patterns before they are committed or submitted. | `B17-secret-scanning-guard` |
| 5 | Role-based access control demo | Shows least privilege by separating student, tutor, admin, and owner permissions. | `B24-access-control` |

## Reflection
Strong security implementations are repeatable, documented, and reduce reliance on memory. The strongest examples in this portfolio are automated or policy-based controls because they continue helping after the initial setup.
