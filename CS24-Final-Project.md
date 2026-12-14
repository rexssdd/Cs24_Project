# CoolMaster AI-Assisted Security Assessment

## Project proposal

CoolMaster is a service and installation application. This project provides an assessor workspace for recording the security posture of an instructor- or owner-approved CoolMaster laboratory. The platform preserves technical evidence, helps assessors explain observations and choose remediation, and records which findings the assessor confirms.

The assessment covers the registered host, approved ports, application modules, and URL boundaries documented in the scope record. The proposed demonstration categories are **Security Configuration**, **Authentication**, and **Session Management**. Use authorized test accounts and synthetic records. The approved lab address, authorization references, and actual coverage belong in the target's scope record.

The implementation uses Laravel and PHP for application and API logic, Blade and Vite for the interface, SQLite for local testing, PostgreSQL for host deployment, and Groq's OpenAI-compatible API for the two advisory features. The platform accepts approved Nmap normal-text and OWASP ZAP Traditional JSON exports.

## Architecture and data design

```mermaid
flowchart LR
    U[Assessor] --> UI[Blade dashboard and review screens]
    UI --> A[Laravel controllers and assessor session guard]
    T[Authorized Nmap and ZAP exports] --> A
    A --> S[Scope and evidence validation]
    S --> D[(SQLite or PostgreSQL)]
    A --> AI[Advisory service]
    AI --> G[Groq]
    A --> R[Printable report and confirmed findings CSV]
    D --> R
```

| Database table | Responsibility |
| --- | --- |
| `targets` | Authorized URL, host, allowed ports, approval references, module boundaries, exclusions, and the current executive summary with its review state. |
| `assessment_sessions` | Target-linked tool imports, passive checks, and assessor-entered category evidence and outcomes. |
| `findings` | Target-linked observations, source, endpoint or service, evidence, severity, verification status, saved advisory, and report remediation. |
| `verification_histories` | Finding-linked decisions with previous and new status and severity, assessor identifier, rationale, and timestamp. |

The target has many assessment sessions and findings. A finding has many verification decisions. The executive advisory is stored on its target. Printable reports combine assessed scope, activity evidence, current approved advisory, confirmed findings, and the verification history.

## Assessment workflow

1. **Define scope.** Record the approved target, authorized ports and paths, approval references, and exclusions.
2. **Reconnaissance.** Import the authorized Nmap export. The platform attributes open TCP services to the registered host and port.
3. **Scanning.** Import authorized ZAP results. An approved compatible host can also use the built-in passive HTTPS header and cookie-attribute check.
4. **Security assessment.** Record evidence and outcomes for at least three categories in the dashboard. Include reviewed checks that found no issue.
5. **AI analysis.** Open a finding and submit an approved evidence excerpt for interpretation, defensive remediation, and a safe verification recommendation. The report workspace can also generate an executive summary and priority rationale from aggregate review data.
6. **Findings verification.** Review the evidence, choose a status, record the rationale, and save the assessor's severity decision.
7. **Risk assessment.** Rank confirmed findings by validated severity. Review and approve the executive summary for the report. Changes to the findings or scope require a fresh summary.
8. **Report generation.** Select the real assessment target and export the printable report or confirmed findings CSV.

Groq advisory requests from finding review send the approved excerpt and category. The executive summary sends counts by verification status, confirmed severity, and confirmed category. Both screens display the source of the result. Local rule-based guidance is available when Groq cannot provide a usable response.

The methodology takes direction from the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) and [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final).

## Final submission and demonstration

| Deliverable | Completion evidence |
| --- | --- |
| Project proposal | Use the proposal above with the group's approved target, scope, and member details. |
| System documentation | Use the architecture, data design, and workflow above with the [setup and deployment instructions](laravel-app/README.md). |
| Functional system | Submit the source and verify the deployed assessor workflow, including a live Groq request with a replacement key. |
| Security assessment evidence | Capture sanitized tool exports, screenshots, three category outcomes, Groq results, and assessor decisions from the approved assessment. Keep the original evidence in the group's authorized storage. |
| Final security report | Export the real target's report after reviewing the findings and approving the executive summary. |
| Final presentation and demonstration | Show scope registration, both imports, category records, both advisory features, a verification decision, and the exported report. Each member should identify and demonstrate their own contribution. |

Use the seeded CoolMaster Demo Laboratory for rehearsal. It contains synthetic observations, and reports that include them carry a demonstration label.
