# TARA security-control mapping

This maps TARA's mechanisms to **NIST SP 800-53 Rev. 5** security controls and to the **OWASP Top 10
for LLM Applications (2025)** risks they help mitigate, and names the test suite that exercises each
claim. It is the project's own self-assessment: it is **not** a certification, an audit, or an
endorsement by NIST or OWASP, and TARA alone does not satisfy any control in full. A control is only
met by an organization's overall system, of which TARA can be one part.

Scope: TARA enforces these controls only for actions routed through its checkpoint (the Claude Code
hook, the MCP gateway, or a direct API integration). The connected software must route protected
operations through TARA and supply accurate action details.

## NIST SP 800-53 Rev. 5

| Control | What the control asks for | How TARA contributes | Evidence (tests) |
|---|---|---|---|
| **AC-3** Access Enforcement | Enforce approved authorizations for access | Every routed action is evaluated against the policy before it runs; protected resources are denied outright and approval cannot unlock them | `test_tara.py` (policy, protected paths), `test_parity.py` |
| **AC-3(2)** Dual Authorization | Two authorized individuals for specified actions | `two_person` approval level; two different codes, fingerprints, or enrolled devices | `test_tara.py`, `test_advanced.py` DeviceTest |
| **AC-4** Information Flow Enforcement | Control where information flows | Data labels (CUI/PHI/SSN) restrict outbound tools after sensitive data is read; destination rules | `test_tara.py` (labels, flow) |
| **AC-6** Least Privilege | Only the access needed for the task | Delegation can only narrow authority; zero standing privilege for listed tools; exact-action, single-use grants | `test_advanced.py` DelegationTest, ZeroStandingTest |
| **AC-6(9)** Log Use of Privileged Functions | Audit privileged functions | Every decision, approval, delegation, lease, revocation and execution is written to the signed audit log | `test_tara.py` (audit), `test_advanced.py` |
| **AC-2(2)** Automated Temporary and Emergency Account Management | Time-limit temporary access | Task leases and delegated authority expire on their own; emergency override is time-boxed | `test_advanced.py` ZeroStandingTest, DelegationTest; `test_tara.py` (emergency) |
| **AU-2 / AU-3 / AU-12** Event Logging, Content, Generation | Log the right events with enough detail | Structured JSONL entries for authorize/approve/deny/consume/execute with action hashes | `test_tara.py`, `test_advanced.py` ExecutionReceiptTest |
| **AU-9(3)** Cryptographic Protection of Audit Information | Protect audit integrity cryptographically | Hash-chained, Ed25519-signed audit log; key rotation with transition signatures | `test_tara.py` (audit tampering, rotation), `test_concurrency.py` (chain under load) |
| **AU-10** Non-repudiation | Irrefutable evidence of actions | Signed approval receipts and signed execution receipts, verifiable with the public key only | `test_tara.py` (receipts), `test_advanced.py` ExecutionReceiptTest |
| **IA-2 / IA-11** Identification and Authentication; Re-authentication | Authenticate the approver; re-authenticate for sensitive actions | One-time codes per request; enrolled approval devices sign each request; device-only approval for chosen risk levels | `test_advanced.py` DeviceTest, DeviceOnlyTest |
| **IR-4** Incident Handling (containment) | Contain incidents | Kill switch, scoped containment of an agent/job/session, automatic tripwires, duress code | `test_tara.py` (freeze, duress), `test_advanced.py` ContainmentTest |
| **AC-2(13)** Disable Accounts for High-risk Individuals | Promptly withdraw access | Real-time revocation, including grants already issued but not yet used | `test_advanced.py` RevocationTest, `test_concurrency.py` |
| **SC-24** Fail in Known State | Fail to a secure state | Fail-closed: unreachable TARA, malformed input, or unreadable state denies; gateway blocks on error | `test_tara.py` (hook fail-closed), `test_advanced.py` GatewayTest |
| **SI-7** Software, Firmware, and Information Integrity | Detect unauthorized changes | Startup attestation of the policy hash into the signed log; execution-bound grants detect changed targets | `test_tara.py` (attestation), `test_advanced.py` ExecutionBoundTest, `test_toctou.py` |
| **CM-4** Impact Analyses | Analyze changes before implementing them | Policy simulation and shadow mode evaluate a candidate policy without enforcing it | `test_advanced.py` SimulationTest, ShadowTest |
| **SA-11** Developer Testing and Evaluation | Security testing by the developer | Attack-scenario test suites, concurrency and TOCTOU tests, sabotage (mutation) checks, CI on three OSes | `.github/workflows/ci.yml` |

## OWASP Top 10 for LLM Applications (2025)

| Risk | How TARA helps | Limits |
|---|---|---|
| **LLM06 Excessive Agency** | Its central purpose: actions are bounded by policy, delegation, leases, budgets and cumulative limits, independently of the model | Only for actions routed through TARA |
| **LLM01 Prompt Injection** | Does not detect injection; limits its *impact*: instructions the agent reads cannot grant permission, and content from untrusted sources makes outbound actions require approval | An injected request that the policy allows will still run |
| **LLM02 Sensitive Information Disclosure** | Data labels and destination rules block or escalate outbound transfers after sensitive data is read | Depends on label patterns matching the data |
| **LLM05 Improper Output Handling** | Model output becomes an action only through the authorization check; exact-action binding stops a changed action from reusing an approval | Does not sanitize output used in other ways |

## What this mapping does not claim

- No FedRAMP, FISMA, SOC 2, or other authorization or certification.
- No coverage of actions that are not routed through TARA.
- The Claude Code hook path has a residual window between TARA's final check and the agent runtime's own execution of a tool; `execute_write` closes it for file writes that TARA performs itself (see `test_toctou.py`).
