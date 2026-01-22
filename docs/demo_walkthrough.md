# Demo walkthrough (SOC L2 perspective)

This walkthrough is written the way a SOC L2 analyst (or hiring manager) will evaluate the repo: **can I understand the workflow, trust the decision points, and see where I would plug it into real telemetry?**

---

## Goal

Show a repeatable pipeline:

**telemetry → detection summary → risk score → policy decision → containment recommendation → analyst-ready notes**

---

## What the demo uses

- Sample “threat” inputs: `_threats.jsonl`
- Python runner: `_main.py`

You can later replace `_threats.jsonl` with:
- Azure Log Analytics (KQL) query results
- Microsoft Defender for Endpoint events
- Any structured JSON event source

---

## Run it

```bash
python _main.py
```

---

## What to look for in output

### 1) Finding summary
A short description of the suspicious pattern:
- what happened
- where it happened
- how confident we are (based on evidence)

### 2) Risk score / severity
A repeatable scoring step:
- not “model vibes”
- not just a single heuristic
- uses thresholds that are easy to tune

### 3) Isolation decision
A policy gate that answers:
- **should we isolate?**
- **are we allowed to isolate?** (constraints)
- **what is the operator’s next step?**

### 4) Analyst notes
The output is meant to be pasted into:
- an incident ticket
- a case note
- a shift handoff summary

---

## How to extend to real SOC telemetry (Azure)

1. Add a KQL query layer that returns JSON for:
   - sign-in bursts / password spray patterns
   - unusual process starts (if available)
   - suspicious outbound destinations

2. Feed those JSON results into the same pipeline:
   - keep logs as **untrusted**
   - enforce schema validation
   - keep containment behind policy gates

See suggested KQL patterns: `docs/kql_queries.md`
