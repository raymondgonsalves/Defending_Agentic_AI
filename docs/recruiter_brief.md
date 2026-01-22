# Recruiter brief (SOC Analyst L2)

**What this project is:**  
A Python demo repo that implements a SOC L2-style triage workflow with **policy-gated containment**. It turns raw event patterns into **structured, auditable findings** and recommends (or blocks) isolation actions based on thresholds.

---

## Why it’s relevant to SOC L2

SOC L2 work is not just “spot alerts.” It’s:

- validating suspicious patterns with evidence
- deciding severity with repeatable criteria
- documenting clearly
- executing safe response actions (containment) only when justified

This repo demonstrates those decision points explicitly.

---

## Skills demonstrated

- Incident triage / investigation structure
- Risk scoring + response gating (policy-driven)
- Secure-by-design handling of untrusted inputs (log/prompt injection awareness)
- Python modular design (separation of concerns)
- Azure-ready telemetry thinking (KQL templates provided)

---

## If you only have 3 minutes

1. README (top-level)
2. `docs/architecture.md` (diagram)
3. `PROCESS_RISK_SCORING_AND_ISOLATION.py` + `ISOLATION_POLICY.py` (decision logic)
4. `validation_isolation.py` (strict output controls)
