# AI Triage Risk Assessment

GRC-style risk assessment of my [AI-Assisted Sentinel Triage](https://github.com/uditprak/AI-Assisted-Sentinel-Triage) project, a Logic App that sends Microsoft Sentinel incident context to an LLM and posts a triage suggestion for the analyst.

The assessment uses **NIST AI RMF 1.0 / AI 600-1** and the **OWASP Top 10 for LLM Applications 2026**, and backs the risk register with hands-on tests (prompt injection, severity agreement, data minimisation).

> **Status:** in progress. Sections marked ⏳ are filled in from real lab runs.

## Contents
| Path | What it is |
| :--- | :--- |
| [`assessment/risk-assessment.md`](assessment/risk-assessment.md) | The report: summary, intake, data flow, risk register, testing, decision, next steps |
| [`diagrams/data-flow.drawio`](diagrams/data-flow.drawio) | Editable data-flow diagram (6 components, trust boundary) |
| [`testing/t1-payloads.md`](testing/t1-payloads.md) | Prompt-injection payloads used in T1 |
| [`testing/t2-severity-comparison.csv`](testing/t2-severity-comparison.csv) | My triage vs the LLM's on 10 incidents |
| [`screenshots/`](screenshots/) | Evidence (IP addresses masked) |
| [`references.md`](references.md) | Frameworks and OWASP 2026 mapping |

## Method
1. **Intake:** what the system sends to the model, and which model it uses
2. **Data flow:** where data crosses the trust boundary
3. **Risk register:** 10 risks scored L × I, with current controls, needed controls and residual risk
4. **Testing:** T1 prompt injection · T2 severity agreement · T3 fields sent to the LLM
5. **Decision and action plan**
