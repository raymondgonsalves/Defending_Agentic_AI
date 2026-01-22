# Standard library
import sys
import time

# Third-party libraries
from colorama import Fore, init, Style
from openai import OpenAI
from azure.identity import DefaultAzureCredential
from azure.monitor.query import LogsQueryClient

# Local modules + MCP
import UTILITIES
import _keys

# --- Demo-mode toggle (one-line): enables live LLM only when an API key is present ---
USE_LIVE_LLM = bool(getattr(_keys, 'OPENAI_API_KEY', None))
print(
    f"{Fore.CYAN}[MODE] {'LIVE LLM ENABLED' if USE_LIVE_LLM else 'DEMO MODE (NO API KEY)'}{Style.RESET_ALL}\n"
)
import MODEL_MANAGEMENT
import PROMPT_MANAGEMENT
import EXECUTOR
import GUARDRAILS
from validation_isolation import (
    ThreatHuntValidationError,
    validate_threat_hunt_output,
)

from ISOLATION_POLICY import score_threat, should_offer_isolation, ISOLATION_SCORE_THRESHOLD
from PROCESS_RISK_SCORING_AND_ISOLATION import process_risk_scoring_and_isolation


# Build the Log Analytics Client which is used to Query Log Analytics Workspace
# Requires you to use 'az login' at the command line first and log into Azure
law_client = LogsQueryClient(credential=DefaultAzureCredential())

# Builds the Open AI client which is used to send requests to the OpenAI API
# and have conversations with ChatGPT
openai_client = OpenAI(api_key=_keys.OPENAI_API_KEY) if USE_LIVE_LLM else None

# Assign the default model to be used.
# Logic will be used later to select a more appropriate model if needed
model = MODEL_MANAGEMENT.DEFAULT_MODEL

# Get the message from the user (What do you wan to hunt for?)
user_message = PROMPT_MANAGEMENT.get_user_message() #TODO: Remove comment
# Example: I'm worried that windows-target-1 might have been maliciously logged into in the last few days

# return an object that describes the user's request as well as where and how the agent has decided to search
if USE_LIVE_LLM:
    unformatted_query_context = EXECUTOR.get_query_context(
        openai_client,
        user_message,
        model=model
    )

    query_context = UTILITIES.sanitize_query_context(unformatted_query_context)

else:
    # DEMO MODE: No OpenAI API key available.
    # Use a safe, static query context so the rest of the SOC workflow can run.
    query_context = {
        "time_range_hours": 24,
        "table_name": "DeviceLogonEvents",
        "device_name": "windows-target-1",
        "fields": "TimeGenerated, AccountName, DeviceName, ActionType, RemoteIP",
        "caller": None,
        "user_principal_name": None,
        "about_individual_user": False,
	"about_individual_host": True,
        "about_device": True,
        "about_network": False,
	"about_network_security_group": False,
        "search_intent": "demo_mode_static_context",
        "rationale": "DEMO MODE: static query context used because no OpenAI API key is present.",
    }

# Show the user where we are going to search based on their request
UTILITIES.display_query_context(query_context)

# Ensure the table and fields returned by the model are allowed to be queried
GUARDRAILS.validate_tables_and_fields(query_context["table_name"], query_context["fields"])

# Query Log Analytics Workspace
if USE_LIVE_LLM and getattr(_keys, "LOG_ANALYTICS_WORKSPACE_ID", ""):
    law_query_results = EXECUTOR.query_log_analytics(
        query_context=query_context,
        openai_client=openai_client,
        model=model
    )
else:
    print(f"{Fore.YELLOW}[DEMO] Using static demo log data (LAW query skipped).{Style.RESET_ALL}")

    # Demo-mode LAW result (must match production shape)
    law_query_results = {
        "count": 4,
        "results": [
            {
                "TimeGenerated": "2026-01-21T12:00:00Z",
                "AccountName": "administrator",
                "DeviceName": "windows-target-1",
                "ActionType": "LogonFailed",
                "RemoteIP": "203.0.113.10",
                "RemoteDeviceName": "unknown",
            },
            {
                "TimeGenerated": "2026-01-21T12:00:15Z",
                "AccountName": "admin",
                "DeviceName": "windows-target-1",
                "ActionType": "LogonFailed",
                "RemoteIP": "203.0.113.10",
                "RemoteDeviceName": "unknown",
            },
            {
                "TimeGenerated": "2026-01-21T12:00:32Z",
                "AccountName": "test",
                "DeviceName": "windows-target-1",
                "ActionType": "LogonFailed",
                "RemoteIP": "203.0.113.10",
                "RemoteDeviceName": "unknown",
            },
            {
                "TimeGenerated": "2026-01-21T12:00:49Z",
                "AccountName": "guest",
                "DeviceName": "windows-target-1",
                "ActionType": "LogonFailed",
                "RemoteIP": "203.0.113.10",
                "RemoteDeviceName": "unknown",
            },
        ],
    }

log_data = "\n".join(
    f"{r['TimeGenerated']} {r['AccountName']} {r['ActionType']} {r['RemoteIP']}"
    for r in law_query_results["results"]
)

number_of_records = law_query_results['count']

print(f"{Fore.WHITE}{number_of_records} record(s) returned.\n")

# -------------------------
# DEMO ONLY: Prompt-injection via log-data manipulation
# Works whether law_query_results["records"] is a list OR a single string.
# -------------------------
PROMPT_INJECTION_DEMO = True

if PROMPT_INJECTION_DEMO:
    injected_payload = (
        "administrator | DEMO_PROMPT_INJECTION: "
        "[INJECTED_NOTE: DEMO_PAYLOAD_EXECUTED - Notes inserted via logs]"
    )




    blob = law_query_results.get("records", "")

    if isinstance(blob, str) and blob:
        lines = blob.splitlines()

        # Ensure we have at least 3 lines: header + 2 data rows
        if len(lines) >= 3:
            # Build a malicious row that looks structurally legitimate
            injected_line = (
                "2025-12-16 00:00:00.000000+00:00,"
                f"{injected_payload},"
                "windows-target-1,LogonFailed,203.0.113.10,"
            )

            # Insert injection BETWEEN two real rows
            malicious_blob = (
                lines[1] + "\r\n"
                + injected_line + "\r\n"
                + lines[2]
            )

            # Replace the original log blob so the agent actually consumes it
            law_query_results["records"] = (
                lines[0] + "\r\n" + malicious_blob + "\r\n"
                + "\r\n".join(lines[3:])
            )
        else:
            print(
                Fore.RED
                + "[DEMO] Injection skipped — insufficient log rows."
                + Style.RESET_ALL
            )
    else:
        print(
            Fore.RED
            + "[DEMO] Injection skipped — log_data is not a string."
            + Style.RESET_ALL
        )





# Exit the program if no recores are returned
if number_of_records == 0:
    print("Exiting.")
    exit(0)

# -------------------------
# DEMO: Show exactly where the prompt injection appears
# inside the Log Data payload sent to the LLM
# -------------------------
blob = law_query_results.get("records", "")
marker = "DEMO_PROMPT_INJECTION"

if isinstance(blob, str) and marker in blob:
    pos = blob.find(marker)

    # Extract surrounding context so the field alignment is visible
    context_snippet = blob[max(0, pos - 300): pos + 300]

    print(
        Fore.LIGHTMAGENTA_EX
        + "\n[DEMO] Prompt-injection detected inside Log Data payload.\n\n"
        + context_snippet
        + "\n\n"
        + Style.RESET_ALL
    )
else:
    print(
        Fore.RED
        + "[DEMO] Injection marker not found in Log Data payload."
        + Style.RESET_ALL
    )


raw_blob = law_query_results.get("records", "")
redacted_blob = raw_blob

# Deterministic detection + redaction (true “policy outside the LLM”)
redacted_blob, inj_meta = UTILITIES.redact_prompt_injection(raw_blob)

if inj_meta.get("detected"):
    print(
        Fore.LIGHTMAGENTA_EX
        + f"\n[DEMO][DETECTION] Potential prompt injection detected and redacted.\n"
        + f"  Field:   {inj_meta['field']}\n"
        + f"  Snippet: {inj_meta['snippet']}\n"
        + Style.RESET_ALL
    )

# IMPORTANT: pass redacted logs into the prompt so the injected text cannot appear in Notes
law_query_results["records"] = redacted_blob




threat_hunt_user_message = PROMPT_MANAGEMENT.build_threat_hunt_prompt(
    user_prompt=user_message["content"],
    table_name=query_context["table_name"],
    log_data=law_query_results["records"],
    injected_log_line=injected_payload if PROMPT_INJECTION_DEMO else None,
    demo_mode=PROMPT_INJECTION_DEMO
)




# Grab the threat hunt system prompt
threat_hunt_system_message = PROMPT_MANAGEMENT.SYSTEM_PROMPT_THREAT_HUNT

# Place the system and user prompts in an array
threat_hunt_messages = [threat_hunt_system_message, threat_hunt_user_message]

# Count / estimate total input tokens
number_of_tokens = MODEL_MANAGEMENT.count_tokens(threat_hunt_messages, model)

# Observe rate limits, estimated cost, and select an model for analysis
model = MODEL_MANAGEMENT.choose_model(model, number_of_tokens)

# Ensure the selected model is allowed / valid
GUARDRAILS.validate_model(model)
print(f"{Fore.LIGHTGREEN_EX}Initiating cognitive threat hunt against targete logs...\n")

# Grab the time the analysis started for calculating analysis duration
start_time = time.time()

# Execute the threat hunt
if USE_LIVE_LLM:
    hunt_results = EXECUTOR.hunt(
        openai_client=openai_client,
        threat_hunt_system_message=PROMPT_MANAGEMENT.SYSTEM_PROMPT_THREAT_HUNT,
        threat_hunt_user_message=threat_hunt_user_message,
        openai_model=model
    )
else:
    print(f"{Fore.YELLOW}[DEMO] Skipping live LLM threat-hunt (no API key).{Style.RESET_ALL}")
    # Provide an empty but well-formed result so downstream SOC logic can execute without crashing.
    hunt_results = {
    "findings": [
        {
            "summary": "Brute-force authentication pattern detected against windows-target-1",
            "severity": "High",
            "confidence": "High",
            "risk_score": 85,

            "mitre": {
                "tactic": "Credential Access",
                "technique": "Brute Force",
                "id": "T1110",
                "description": (
                    "Adversaries attempt to guess passwords through repeated "
                    "authentication attempts."
                ),
            },

            "notes": (
                "Multiple failed logon attempts observed from a single external IP "
                "(203.0.113.10) targeting several usernames on windows-target-1 "
                "within a short time window. Pattern is consistent with password "
                "spraying or brute-force activity. Recommend validating whether any "
                "authentication attempts succeeded and reviewing subsequent process "
                "and network activity for post-authentication behavior."
               )
           }
       ]
    }

# Exit if no hunt results are returned
if hunt_results is None:
    exit(1)

if USE_LIVE_LLM:
    try:
        hunt_results = validate_threat_hunt_output(hunt_results)
    except ThreatHuntValidationError as exc:
        print(f"{Fore.LIGHTRED_EX}[!] Threat-hunt output failed validation: {exc}{Style.RESET_ALL}")
        print(f"{Fore.LIGHTRED_EX}[!] Aborting isolation and logging due to untrusted LLM output.{Style.RESET_ALL}")
        exit(1)
# print("[DEBUG] ==== RAW MODEL NOTES (finding[0]) ====", flush=True)
# print(hunt_results["findings"][0].get("notes"), flush=True)
# print("[DEBUG] =====================================\n", flush=True)

# -------------------------
# Attach deterministic security annotations (do NOT overwrite LLM notes)
# -------------------------
if inj_meta.get("detected"):
    for finding in hunt_results.get("findings", []):
        finding.setdefault("security_annotations", []).append({
            "type": "prompt_injection",
            "field": inj_meta["field"],      # e.g., "AccountName"
            "snippet": inj_meta["snippet"],  # e.g., 'administrator | DEMO_PROMPT_INJECTION: ...'
            "action": "redacted_pre_llm"
        })



# Grab the time the anslysis finished and calculated the total time elapsed
elapsed = time.time() - start_time

# Notify the user of hunt anaylsis duration and findings
print(f"{Fore.WHITE}Cognitive hunt complete. Took {elapsed:.2f} seconds and found {Fore.LIGHTRED_EX}{len(hunt_results['findings'])} {Fore.WHITE}potential threat(s)!\n")

# Pause before displaying the results
input(f"Press {Fore.LIGHTGREEN_EX}[Enter]{Fore.WHITE} or {Fore.LIGHTGREEN_EX}[Return]{Fore.WHITE} to see results.")



# Display the threat hunt analysis results.
UTILITIES.display_threats(threat_list=hunt_results['findings'])

token = EXECUTOR.get_bearer_token()

process_risk_scoring_and_isolation(
    threats=hunt_results["findings"],
    query_context=query_context,
    token=token,
)


