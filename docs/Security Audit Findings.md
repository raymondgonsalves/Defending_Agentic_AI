# Security Audit Findings for the SOC Agentic AI Agent

---

## High — Hardcoded credentials committed to source

**File/Lines:** `_keys.py` L1–L3 (consumed at `_main.py` L22–L25)

```python
OPENAI_API_KEY = ""
LOG_ANALYTICS_WORKSPACE_ID = "60c7f53e-249a-4077-b68e-55a4ae877d7c"
```

**Issue:**  
Secrets are expected to be stored directly in the repository. Anyone with repository access (git clone, screenshots, crash dumps) can read or accidentally leak the OpenAI key and Azure workspace identifier.

**Attack scenario:**  
If an analyst ever pastes a real API key here and commits/pushes, an adversary who gains repo access or monitors VCS history can exfiltrate the key, run arbitrary LLM workloads, exhaust quotas, or pivot into the Azure environment via the workspace ID.

**Remediation:**  
Load all secrets from environment variables or a dedicated secret store (Azure Key Vault, HashiCorp Vault). Remove `_keys.py` from source control, replace usage with `os.environ[...]`, and ensure `.env` / secret files are gitignored.

**Reference:**  
OWASP ASVS 4.0 §2.8 / §6.2 (Secure Secret Storage); NIST 800-53 Rev. 5 SC-28

---

## Critical — KQL injection via insufficient literal sanitization

**File/Lines:** `UTILITIES.py` L82–105, `EXECUTOR.py` L153–175

```python
def sanitize_literal(s: str) -> str:
    return str(s).replace("|", " ").replace("\n", " ").replace(";", " ")
```

**Issue:**  
User- or LLM-provided values are interpolated directly into KQL strings. The sanitizer removes only pipes, newlines, and semicolons, leaving quotes and braces untouched, enabling KQL injection.

**Attack scenario:**  
An attacker supplies a crafted device name such as `" | take 1000 //`, rewriting the query pipeline to dump unrelated tables or exfiltrate telemetry.

**Remediation:**  
Never concatenate untrusted strings into KQL. Use parameterized queries or `let` bindings. At minimum, escape quotes and enforce strict allowlists with regex validation.

**Reference:**  
OWASP Top 10 2021 A03 (Injection); Microsoft guidance on secure KQL construction

---

## High — OData filter injection against MDE API

**File/Lines:** `EXECUTOR.py` L23–55

```python
filter_q = urllib.parse.quote(f"startswith(computerDnsName,'{device_name}')")
```

**Issue:**  
`device_name` is embedded inside an OData `$filter` expression before encoding. Server-side decoding allows injection.

**Attack scenario:**  
A payload such as `foo') or 1 eq 1 or ('` causes the API to return all accessible machines, leaking asset inventory.

**Remediation:**  
Escape single quotes before formatting or use OData helper libraries. Enforce strict hostname validation and prefer exact matches.

**Reference:**  
OWASP API Security Top 10 — API8: Injection

---

## High — Prompt / log injection into threat-hunt LLM

**File/Lines:** `PROMPT_MANAGEMENT.py` L428–444, `EXECUTOR.py` L201–204, `_main.py` L66–114

**Issue:**  
Raw analyst prompts and CSV log data are embedded verbatim into the LLM context without delimiters or injection guards.

**Attack scenario:**  
An attacker injects instructions via log fields, causing the model to fabricate findings, leak data, or recommend unsafe actions.

**Remediation:**  
Wrap logs in inert code fences, implement prompt-injection detection, and prefer structured tool calls over concatenated strings.

**Reference:**  
OWASP Top 10 for LLMs — LLM01 Prompt Injection; LLM07 Insecure Output Handling

---

## High — Unvalidated LLM output drives isolation workflow

**File/Lines:** `EXECUTOR.py` L82–108, `_main.py` L125–155

**Issue:**  
LLM-generated JSON is trusted blindly and directly influences host isolation decisions.

**Attack scenario:**  
A manipulated model response triggers isolation of the wrong host, causing self-inflicted denial of service or hiding active threats.

**Remediation:**  
Validate responses against strict schemas, apply deterministic scoring outside the LLM, and treat model output as advisory only.

**Reference:**  
OWASP LLM Top 10 — LLM05 Excessive Agency

---

## Medium — Isolation API success check always true

**File/Lines:** `EXECUTOR.py` L58–80

```python
if resp.status_code == 201 or 200:
    return True
```

**Issue:**  
The condition always evaluates true, causing false-positive success reporting.

**Attack scenario:**  
Containment failures are silently ignored, leaving compromised hosts active.

**Remediation:**  
Explicitly check valid status codes and surface failures to the analyst.

**Reference:**  
OWASP ASVS 4.0 §10.3; CWE-253

---

## Coverage

Reviewed `_main.py`, `EXECUTOR.py`, `PROMPT_MANAGEMENT.py`, `MODEL_MANAGEMENT.py`, `GUARDRAILS.py`, `UTILITIES.py`, `_keys.py`, `_threats.jsonl`, and supporting documentation.

**Next steps:**  
Address critical and high findings first, then re-run the agent with mitigations in place and add automated regression tests.
