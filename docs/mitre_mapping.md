# MITRE ATT&CK mapping (lightweight)

This repo is a workflow pattern, so the exact technique mapping depends on the dataset you feed it.

Below are **common** mappings for the types of patterns this demo is designed to process.

---

## Example patterns

### Password spray / brute-force style bursts
- **T1110 — Brute Force** (Credential Access)

**Evidence typically used**
- many failures from one IP
- many distinct usernames
- short timeframe
- sometimes a follow-on success

**SOC L2 actions**
- confirm any successful auth
- lock/reset impacted accounts
- block source IPs / tighten conditional access
- hunt for follow-on activity (process/network)

---

## Extending the repo
If you wire in additional telemetry, you can add more mappings:

- **Execution**: suspicious process launches (PowerShell, mshta, rundll32)
- **Persistence**: scheduled tasks, run keys
- **Discovery**: net.exe, nltest, whoami, directory listing patterns
- **C2**: periodic beacons, rare destinations, DNS anomalies

---

## Why this matters
Recruiter / manager translation:
- This pipeline shows you can **connect detections to response playbooks**
- You understand **confidence + impact** decision making
- You design automation with **policy controls**
