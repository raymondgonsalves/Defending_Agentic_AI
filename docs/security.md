# Security notes

This repository is designed to *demonstrate* a real-world class of failures in “LLM-assisted SOC workflows”:

- **Prompt/log injection**: attacker-controlled strings in telemetry can influence model output.
- **Over-trusting LLM output**: using the model’s confidence or natural language recommendations
  as direct input to containment actions (isolation) is unsafe.

## Safe defaults in this repo

- `_keys.py` reads secrets from environment variables.
- `.env` is ignored by git.
- The validation layer (`validation_isolation.py`) provides deterministic checks for:
  - suspicious injection patterns
  - missing/invalid fields
  - unsafe isolation triggers

## Operational guidance

- Treat this as a *demo* unless you have:
  - strong input validation
  - tight allowlists for KQL/table access
  - strict JSON schema enforcement on model output
  - clear human-in-the-loop approval for containment actions
