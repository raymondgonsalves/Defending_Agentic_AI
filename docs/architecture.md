# Architecture (SOC L2 pipeline)

This repository implements a **policy-gated triage workflow**:

**telemetry → summarization → validation → risk scoring → response decision → analyst report**

---

## High-level data flow

```mermaid
flowchart LR
  A[Telemetry / Events\n(sample: _threats.jsonl)] --> B[Prompt construction\nPROMPT_MANAGEMENT.py]
  B --> C[LLM call + structured JSON\nEXECUTOR.py]
  C --> D[Strict validation\nvalidation_isolation.py]
  D --> E[Risk scoring\nPROCESS_RISK_SCORING_AND_ISOLATION.py]
  E --> F[Isolation policy gate\nISOLATION_POLICY.py]
  F --> G[Analyst-ready output\nnotes + next steps]
```

---

## Trust boundaries (important)

Treat **all logs and event fields as hostile input**.

- Logs can contain attacker-controlled strings (usernames, URLs, command lines)
- Those strings can be used to manipulate a model if you pass them through naïvely

This is why the pipeline has:
- guardrails (`GUARDRAILS.py`)
- strict parsing (`validation_isolation.py`)
- a policy gate (`ISOLATION_POLICY.py`) before any containment

---

## Module map (where things live)

- `_main.py`
  - Entrypoint for the demo run.

- `EXECUTOR.py`
  - Orchestrates:
    - context building
    - model call(s)
    - assembling the final structured output

- `PROMPT_MANAGEMENT.py`
  - Builds prompts and ensures logs are treated as data, not instructions.

- `GUARDRAILS.py`
  - Patterns and constraints to reduce prompt/log injection impact.

- `validation_isolation.py`
  - Validates model output with strict schema checks.

- `PROCESS_RISK_SCORING_AND_ISOLATION.py`
  - Risk scoring + decision assembly.

- `ISOLATION_POLICY.py`
  - The “no surprises” layer:
    - thresholds
    - deny/allow conditions
    - containment constraints

---

## Extending to production SOC environments

This demo uses a local JSONL file as “telemetry.” In production, the same flow typically looks like:

- Azure Log Analytics (KQL) → structured findings → case system (Sentinel / SOAR)
- Defender telemetry → scoring → human approval → isolate device

This repo is intentionally modular so you can swap the telemetry source without rewriting the decision logic.
