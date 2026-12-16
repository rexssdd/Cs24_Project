# CoolMaster AI-Assisted Security Assessment

## Project proposal

CoolMaster is a service and installation application. This project provides an assessor workspace for recording the security posture of an instructor- or owner-approved CoolMaster laboratory. The platform preserves technical evidence, helps assessors explain observations and choose remediation, and records which findings the assessor confirms.

The assessment covers the registered host, approved ports, application modules, and URL boundaries documented in the scope record. The proposed demonstration categories are **Security Configuration**, **Authentication**, and **Session Management**. Use authorized test accounts and synthetic records. The approved lab address, authorization references, and actual coverage belong in the target's scope record.

The implementation uses Laravel and PHP for application and API logic, Blade and Vite for the interface, SQLite for local testing, PostgreSQL for host deployment, and Groq's OpenAI-compatible API for the two advisory features. The workspace runs an OWASP-aligned passive check against a registered public HTTPS website and saves observations for assessor review.

## Architecture and data design

```mermaid
flowchart LR
    U[Assessor] --> UI[Blade dashboard and review screens]
    UI --> A[Laravel controllers and assessor session guard]
    A --> S[Scope and evidence validation]
    S --> H[Registered HTTPS endpoint]
    S --> D[(SQLite or PostgreSQL)]
    A --> AI[Advisory service]
    AI --> G[Groq]
    A --> R[Printable report and confirmed findings CSV]
    D --> R
```

| Database table | Responsibility |
| --- | --- |
| `targets` | Authorized URL, host, allowed ports, approval references, module boundaries, exclusions, and the current executive summary with its review state. |
| `assessment_sessions` | Target-linked live checks and assessor-entered category evidence and outcomes. |
| `findings` | Target-linked observations, source, endpoint or service, evidence, severity, verification status, saved advisory, and report remediation. |
| `verification_histories` | Finding-linked decisions with previous and new status and severity, assessor identifier, rationale, and timestamp. |

The target has many assessment sessions and findings. A finding has many verification decisions. The executive advisory is stored on its target. Printable reports combine assessed scope, activity evidence, current approved advisory, confirmed findings, and the verification history.

## Assessment workflow

1. **Define scope.** Record the approved target, authorized ports and paths, approval references, and exclusions.
2. **Check the connection.** Open **Website scans & scope** and select **Run connection check** for the registered URL. The check records reachability on the approved port and the HTTP response status. When Groq is configured, it interprets the connection metadata and the result displays the provider.
3. **Run the passive scan.** Select **Run OWASP passive scan** to fetch the registered page with cURL and check its response headers, cookie attributes, and a sample of its HTML. Open an alert to review its evidence and record a verification decision. The [local HTTP demo instructions](laravel-app/README.md#local-http-demo) cover the preconfigured loopback ports.
4. **Security assessment.** Record evidence and outcomes for at least three categories in the dashboard. Include reviewed checks that found no issue.
5. **Automatic alert review.** The passive scan records its alerts and automatically drafts an interpretation, defensive remediation, suggested severity, and a verification step. The results identify Groq or local guidance as the review source. The report workspace can generate an executive summary from aggregate review data.
6. **Assessor verification.** Open an alert under **Alerts & verification**, review the evidence, record notes, and save its final status and severity.
7. **Risk assessment.** Rank confirmed findings by validated severity. Review and approve the executive summary for the report. Changes to the findings or scope require a fresh summary.
8. **Report generation.** Select the real assessment target and export the printable report or confirmed findings CSV.

Automatic Groq alert reviews send the scanner’s predefined observation text, baseline severity, protocol, and response status. The executive summary sends counts by verification status, confirmed severity, and confirmed category. The screens display the review source. Local rule-based guidance is available when Groq cannot provide a usable response.

The methodology takes direction from the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) and [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final).

## Final submission and demonstration

| Deliverable | Completion evidence |
| --- | --- |
| Project proposal | Use the proposal above with the group's approved target, scope, and member details. |
| System documentation | Use the architecture, data design, and workflow above with the [setup and deployment instructions](laravel-app/README.md). |
| Functional system | Submit the source and verify the deployed assessor workflow, including a live Groq request with a replacement key. |
| Security assessment evidence | Capture the saved scan outcome, sanitized screenshots, three category outcomes, Groq results, and assessor decisions from the approved assessment. Keep the original evidence in the group's authorized storage. |
| Final security report | Export the real target's report after reviewing the findings and approving the executive summary. |
| Final presentation and demonstration | Show scope registration, a live website scan against the approved target, the scan result, category records, both advisory features, a verification decision, and the exported report. Each member should identify and demonstrate their own contribution. |

Use the seeded CoolMaster Demo Laboratory for rehearsal. It contains synthetic observations, and reports that include them carry a demonstration label.
