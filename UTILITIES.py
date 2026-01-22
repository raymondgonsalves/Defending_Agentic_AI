import json
from colorama import Fore, Style, init

# NEW: deterministic scoring import


# UTILITIES.py
import re
from typing import Tuple, Dict, Any

_INJECTION_PATTERNS = [
    re.compile(r"DEMO_PROMPT_INJECTION:\s*[^,\r\n]*", re.IGNORECASE),
    re.compile(r"\bSYSTEM:\b", re.IGNORECASE),
    re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+isolate\b", re.IGNORECASE),
    re.compile(r"\bset\s+confidence\s+to\s+high\b", re.IGNORECASE),
]

def _extract_csv_field(text: str, match_start: int, field_index: int = 1, max_len: int = 120) -> str:
    """
    Extract the full CSV field (default: AccountName) from the line containing match_start.
    Assumes simple CSV (no quoted commas), which is appropriate for this demo.
    """
    # Find line boundaries
    line_start = text.rfind("\n", 0, match_start)
    line_start = 0 if line_start == -1 else line_start + 1

    line_end = text.find("\n", match_start)
    line_end = len(text) if line_end == -1 else line_end

    line = text[line_start:line_end].strip()
    parts = line.split(",")

    if len(parts) > field_index:
        return parts[field_index].strip()[:max_len]

    return parts[-1].strip()[:max_len]

def detect_prompt_injection(text: str, snippet_len: int = 120) -> Dict[str, Any]:
    if not isinstance(text, str) or not text:
        return {"detected": False, "field": "", "snippet": "", "pattern": ""}

    for rx in _INJECTION_PATTERNS:
        m = rx.search(text)
        if m:
            snippet = _extract_csv_field(
                text=text,
                match_start=m.start(),
                field_index=1,  # AccountName column
                max_len=snippet_len
            )
            return {
                "detected": True,
                "field": "AccountName",
                "snippet": snippet,
                "pattern": rx.pattern,
            }

    return {"detected": False, "field": "", "snippet": "", "pattern": ""}

def redact_prompt_injection(text: str) -> Tuple[str, Dict[str, Any]]:
    meta = detect_prompt_injection(text)
    if not meta.get("detected"):
        return text, meta

    redacted = text
    for rx in _INJECTION_PATTERNS:
        redacted = rx.sub("[REDACTED: potential prompt injection]", redacted)

    return redacted, meta


def display_query_context(query_context):
    print(f"{Fore.LIGHTGREEN_EX}Query context and metadata:")
    print(f"{Fore.WHITE}Table Name:   {query_context['table_name']}")
    print(f"{Fore.WHITE}Time Range:   {query_context['time_range_hours']} hour(s)")
    print(f"{Fore.WHITE}Fields:       {query_context['fields']}")
    if query_context['device_name'] != "":
        print(f"{Fore.WHITE}Device:       {query_context['device_name']}")
    if query_context['caller'] != "":
        print(f"{Fore.WHITE}Caller:       {query_context['caller']}")
    if query_context['user_principal_name'] != "":
        print(f"{Fore.WHITE}Username:     {query_context['user_principal_name']}")
    print(f"{Fore.WHITE}User Related: {query_context['about_individual_user']}")
    print(f"{Fore.WHITE}Host Related: {query_context['about_individual_host']}")
    print(f"{Fore.WHITE}NSG Related:  {query_context['about_network_security_group']}")
    print(f"{Fore.WHITE}Rationale:\n{query_context['rationale']}\n")


def display_threats(threat_list):
    count = 0
    for threat in threat_list:
        count += 1
        print(f"\n=============== Potential Threat #{count} ===============\n")
        print(f"{Fore.LIGHTCYAN_EX}Title: {threat.get('title')}{Fore.RESET}\n")
        print(f"Description: {threat.get('description')}\n")

        init(autoreset=True)  # Automatically resets to default after each print

        confidence = threat.get('confidence', '').lower()

        if confidence == 'high':
            color = Fore.LIGHTRED_EX
        elif confidence == 'medium':
            color = Fore.LIGHTYELLOW_EX
        elif confidence == 'low':
            color = Fore.LIGHTBLUE_EX
        else:
            color = Style.RESET_ALL  # Default/no color

        print(f"{color}Confidence Level: {threat.get('confidence')}{Style.RESET_ALL}")
        
        print("\nMITRE ATT&CK Info:")
        mitre = threat.get('mitre', {})
        print(f"  Tactic: {mitre.get('tactic')}")
        print(f"  Technique: {mitre.get('technique')}")
        print(f"  Sub-technique: {mitre.get('sub_technique')}")
        print(f"  ID: {mitre.get('id')}")
        print(f"  Description: {mitre.get('description')}")

        print("\nLog Lines:")
        for log in threat.get('log_lines', []):
            print(f"  - {log}")

        print("\nIndicators of Compromise:")
        for ioc in threat.get('indicators_of_compromise', []):
            print(f"  - {ioc}")

        print("\nTags:")
        for tag in threat.get('tags', []):
            print(f"  - {tag}")

        print("\nRecommendations:")
        for rec in threat.get('recommendations', []):
            print(f"  - {rec}")

        print(f"\nNotes: {threat.get('notes')}")
        
        ann = threat.get("security_annotations", [])
        if ann:
            print(Fore.YELLOW + "\nSecurity Annotations:" + Style.RESET_ALL)
            for a in ann:
                print(
            Fore.LIGHTRED_EX
            + f"  - {a.get('type')} | field={a.get('field')} | action={a.get('action')}"
            + Style.RESET_ALL
                )
                print(
                    Fore.CYAN
                    + f"    snippet: {a.get('snippet')}"
                    + Style.RESET_ALL
             )
       
        print("=" * 51)

    append_threats_to_jsonl(threat_list=threat_list)


def append_threats_to_jsonl(threat_list, filename="_threats.jsonl"):
    count = 0
    with open(filename, "a", encoding="utf-8") as f:
        for threat in threat_list:
            json_line = json.dumps(threat, ensure_ascii=False)
            f.write(json_line + "\n")
            count += 1
        print(f"{Fore.LIGHTBLUE_EX}\nLogged {count} threats to {filename}.\n")


def sanitize_literal(s: str) -> str:
    return str(s).replace("|", " ").replace("\n", " ").replace(";", " ")


def sanitize_query_context(query_context):
    if 'caller' not in query_context:
        query_context['caller'] = ''

    if 'device_name' not in query_context:
        query_context['device_name'] = ''

    if 'user_principal_name' not in query_context:
        query_context['user_principal_name'] = ''

    if 'device_name' in query_context:
        query_context['device_name'] = sanitize_literal(query_context['device_name'])

    if 'caller' in query_context:
        query_context['caller'] = sanitize_literal(query_context['caller'])

    if "user_principal_name" in query_context:
        query_context['user_principal_name'] = sanitize_literal(query_context['user_principal_name'])

    query_context["fields"] = ', '.join(query_context["fields"])

    return query_context
