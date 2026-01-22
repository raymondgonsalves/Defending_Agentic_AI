# Defending Agentic AI  
**Emerging roles for cybersecurity professionals: defending agentic AI systems**

Agentic AI is increasingly embedded into security operations, cloud automation, and incident response workflows. While these systems improve speed and scale, they also introduce **new attack surfaces, trust boundaries, and failure modes** that traditional SOC processes were not designed to handle.

This project demonstrates how a **SOC Level 2 (L2) analyst mindset** applies to **defending agentic AI agents** — focusing on validation, risk-based decision making, and human-auditable response rather than blind automation.

Rather than showcasing how to *build* AI, this repository focuses on how **security professionals defend AI-driven systems** inside real SOC workflows.

---

## SOC L2 Problem Statement

As AI agents gain autonomy in detection, enrichment, and response pipelines, SOC teams must address:

- How to **treat AI inputs as hostile telemetry**
- How to prevent **over-trust in model output**
- How to enforce **policy gates before automated response**
- How to preserve **human-reviewable evidence and accountability**

This project models those controls explicitly — aligning AI behavior with **SOC L2 investigation, escalation, and containment responsibilities**.

---

## What This Project Demonstrates (SOC L2–Aligned)

- Advanced alert triage and investigation logic  
- Risk-based scoring before response execution  
- Detection of **prompt injection and log manipulation**  
- Policy-gated automation (human-in-the-loop by design)  
- Evidence-driven summaries suitable for escalation or IR handoff  
- Clear separation between **telemetry ingestion, analysis, decision, and action**

These patterns reflect how modern SOC L2 analysts operate when working alongside AI-assisted tools.

---

## What a SOC L2 Reviewer Should Notice

- **Evidence-driven findings** (summarized from log context — not intuition)
- **Deterministic gating** before any disruptive action (policy + thresholds)
- **Guardrails against prompt/log injection** (logs treated as hostile input)
- **Clear decision trail** explaining why containment did or did not occur
- **Operator-friendly output**: concise findings with recommended next steps

This repository is designed to be skimmed quickly and understood fast by SOC leads and hiring managers.

---

## AI-Augmented SOC Use Case

This repository simulates a defensive pipeline where:

1. Security telemetry is ingested and treated as **untrusted input**
2. An AI agent produces investigative context (not decisions)
3. Risk scoring logic validates severity and confidence
4. Policy gates determine whether containment is permitted
5. Output is documented for analyst review and auditability

This mirrors real SOC environments where AI assists analysts — but does not replace judgment.

---

## Demo Flow

1. **Ingest / load events** (example dataset included; Azure Log Analytics can be wired in)
2. **Summarize suspicious patterns** into a structured finding
3. **Score risk** using deterministic, policy-driven logic
4. **Enforce containment policy**
   - No isolate for low/medium confidence findings
   - Isolation permitted only for high confidence / high impact scenarios
5. **Generate an analyst-ready report** explaining what happened, why, and next steps

See: [`docs/demo_walkthrough.md`](docs/demo_walkthrough.md)

---

## Architecture Overview

**High-level flow:**

- Telemetry ingestion (logs, alerts, events)
- AI-assisted analysis and summarization
- Deterministic validation and risk scoring
- Policy enforcement
- Optional containment action
- Analyst-ready reporting

**Core design principle:**  
> AI output is advisory, never authoritative.

All actions require validation logic consistent with SOC escalation models.

---

## Threat Model Considerations

This project explicitly defends against:

- Prompt injection via log or alert content  
- Model manipulation through malformed telemetry  
- Over-privileged automated response paths  
- Loss of auditability in AI-driven decisions  

These risks reflect **emerging AI security challenges now entering SOC operations**.

---

## MITRE ATT&CK Alignment (Representative)

The investigation logic aligns with common SOC L2 triage patterns, including:

- Initial Access / Credential Abuse
- Execution and Persistence indicators
- Lateral Movement signals
- Command and Control behaviors

A lightweight mapping is provided in:  
[`docs/mitre_mapping.md`](docs/mitre_mapping.md)

---

## Technology Stack

- **Python 3.10+**
- **AI-assisted analysis** (structured JSON output)
- **Validation, guardrails, and policy layers** before response
- **Azure Log Analytics / KQL** (conceptual integration; sample dataset included)

---

## Repository Structure

- `_main.py` — entrypoint / demo runner  
- `EXECUTOR.py` — orchestration and result assembly  
- `PROMPT_MANAGEMENT.py` — prompt construction and safety boundaries  
- `validation_isolation.py` — strict schema validation  
- `PROCESS_RISK_SCORING_AND_ISOLATION.py` — scoring and containment logic  
- `ISOLATION_POLICY.py` — policy thresholds and constraints  
- `GUARDRAILS.py` — hostile input protections  
- `_threats.jsonl` — sample telemetry used for demo runs  

Architecture details: [`docs/architecture.md`](docs/architecture.md)

---

## Getting Started (Windows + WSL)

```bash
git clone https://github.com/<your-username>/Defending-Agentic-AI.git
cd Defending-Agentic-AI
chmod +x setup.sh
./setup.sh
```

> Windows users should use **WSL** to mirror real-world Linux and CI/CD environments.

---

## Run the Demo

```bash
python _main.py
```

Expected output:
- Structured investigative finding
- Risk score and severity
- Whether containment would be permitted
- Analyst notes and recommended next steps

---

## What I’d Say in an Interview (2 Minutes)

- I built a **policy-gated SOC triage pipeline** that produces **structured, auditable findings**.
- Logs are treated as **untrusted input**, with guardrails preventing model manipulation.
- Responsibilities are separated: **prompting, validation, scoring, and response** are isolated modules.
- The design is portable — sample data can be replaced with **Azure Log Analytics KQL**, and containment can map to EDR or SOAR actions.

---

## Why This Matters for SOC Teams

As AI becomes embedded into SOC tooling:

- Analysts must understand **where AI can fail**
- Automation must be **reviewable and reversible**
- Decisions must remain **defensible and auditable**

This project demonstrates how SOC professionals can safely integrate AI without sacrificing security fundamentals.

---

## Safety / Disclaimer

This repository includes containment logic for demonstration purposes only.  
**Do not auto-isolate production systems** without:

- Strong allowlists
- Staged rollout
- Human-in-the-loop approvals
- Monitoring and rollback plans

See: [`docs/security.md`](docs/security.md)

---

## License

MIT
