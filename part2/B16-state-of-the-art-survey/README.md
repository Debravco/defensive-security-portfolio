# B16 - Survey of current state-of-the-art cybersecurity solutions

## What I surveyed
I surveyed modern defensive cybersecurity solutions and grouped them by the security problem they address.

| Area | Current solution direction | Why it matters |
|---|---|---|
| Identity security | Passkeys / phishing-resistant MFA | Reduces phishing, credential stuffing, and password reuse risk. |
| Architecture | Zero Trust Architecture | Moves away from trusting a network perimeter and requires continuous verification. |
| Software supply chain | Dependency scanning, secret scanning, CodeQL/code scanning | Finds vulnerable dependencies, leaked credentials, and code-level security issues earlier. |
| Detection engineering | IDS/IPS, EDR/XDR, SIEM rules, MITRE ATT&CK mapping | Detects suspicious activity and maps it to known attacker techniques. |
| Vulnerability management | CISA KEV + risk-based prioritisation | Prioritises vulnerabilities with known exploitation rather than treating all CVEs equally. |
| AI/LLM security | OWASP LLM Top 10 mitigations such as prompt-injection controls and output handling | Helps secure applications that use generative AI. |

## Evaluation
The strongest pattern across the survey is layered defence. No single tool solves cybersecurity. A strong approach combines identity hardening, secure development, monitoring, patch prioritisation, and user education.

## References to include in final report
- NIST Cybersecurity Framework 2.0
- NIST SP 800-207 Zero Trust Architecture
- FIDO Alliance passkeys guidance
- GitHub CodeQL, Dependabot, and secret scanning documentation
- CISA Known Exploited Vulnerabilities Catalog
- MITRE ATT&CK Enterprise matrix
- OWASP Top 10 for LLM Applications 2025
