# ISOLATION_POLICY.py
"""
Deterministic scoring and isolation gate for SOC Agent.

Goal:
- Do NOT rely solely on LLM "confidence" (Low/Medium/High)
- Use log evidence + MITRE + tags + IOCs to compute a numeric risk score
- Only allow isolation when BOTH:
    1) score is above a threshold
    2) basic evidence conditions are met (IOCs, log lines, etc.)

This keeps the LLM in an advisory role instead of being the single source
of truth for isolation decisions.
"""

from typing import Tuple, Any, Dict, List

# You can tune these
ISOLATION_SCORE_THRESHOLD = 80  # 0–100 scale


SEVERE_TACTICS = {
    "lateral movement",
    "credential access",
    "privilege escalation",
    "command and control",
    "exfiltration",
    "persistence",
}

HIGH_RISK_TAGS = {
    "ransomware",
    "lateral movement",
    "credential theft",
    "persistence",
    "c2",
    "data exfiltration",
}


def _safe_len(obj: Any) -> int:
    if isinstance(obj, (list, str, dict)):
        return len(obj)
    return 0


#UPDATED CODE FOR DISPLAYING THE DEBUG EXPLANATION STRING FOR THE SCORE THREAT FUNCTION
def score_threat(finding: Dict[str, Any]) -> Tuple[int, str, int]:
    """
    Returns:
        final_score (int)   - capped at 100 (used for decisions)
        explanation (str)   - multi-line breakdown (SOC-friendly wording)
        raw_score (int)     - uncapped score (for debugging/demo)
    """

    raw_score = 0
    explanation_parts: List[str] = []

    # 1) Confidence (advisory, not decisive)
    conf = str(finding.get("confidence", "")).lower()
    if conf == "low":
        raw_score += 10
        explanation_parts.append("+10 points — Low confidence assessment")
    elif conf == "medium":
        raw_score += 25
        explanation_parts.append("+25 points — Medium confidence assessment")
    elif conf == "high":
        raw_score +=40
        explanation_parts.append("+40 points — High confidence assessment")

    # 2) IOCs (hard evidence)
    iocs: List[str] = finding.get("indicators_of_compromise", []) or []
    num_iocs = _safe_len(iocs)
    if num_iocs > 0:
        ioc_points = min(num_iocs, 5) * 8
        raw_score += ioc_points
        explanation_parts.append(
            f"+{ioc_points} points — {num_iocs} indicator(s) of compromise observed"
        )

    # 3) Log evidence volume
    log_lines: List[str] = finding.get("log_lines", []) or []
    num_logs = _safe_len(log_lines)
    if num_logs >= 10:
        raw_score += 5
        explanation_parts.append("+5 points — 10 or more supporting log entries")
    elif num_logs >= 3:
        raw_score += 2
        explanation_parts.append("+2 points — Between 3 and 9 supporting log entries")

    # 4) MITRE tactic severity
    mitre = finding.get("mitre", {}) or {}
    tactic = str(mitre.get("tactic", "")).lower()
    if tactic in SEVERE_TACTICS:
        raw_score += 20
        explanation_parts.append(
            f"+20 points — High-risk MITRE tactic detected ({tactic})"
        )

    # 5) High-risk tags
    tags = [str(t).lower() for t in finding.get("tags", []) or []]
    overlap = HIGH_RISK_TAGS.intersection(tags)
    if overlap:
        tag_points = min(len(overlap), 3) * 5
        raw_score += tag_points
        explanation_parts.append(
            f"+{tag_points} points — High-risk classification tags: {', '.join(sorted(overlap))}"
        )

    # 6) Recommendations
    recs = [str(r).lower() for r in finding.get("recommendations", []) or []]
    if any("isolate" in r or "contain" in r for r in recs):
        raw_score += 10
        explanation_parts.append(
            "+10 points — Recommended action includes isolation or containment"
        )
    elif any("escalate" in r or "create incident" in r for r in recs):
        raw_score += 5
        explanation_parts.append(
            "+5 points — Recommended action includes escalation or incident creation"
        )

    final_score = min(raw_score, 100)
    explanation = "\n".join(explanation_parts)

    return final_score, explanation, raw_score


    
def should_offer_isolation(
    finding: Dict[str, Any],
    about_individual_host: bool,
) -> bool:
    """
    Decide if this finding is even ELIGIBLE for isolation workflow.

    Conditions:
    - Must be about an individual host
    - Must have at least 1 IOC
    - Must have at least 3 log_lines
    - score_threat(...) must be >= ISOLATION_SCORE_THRESHOLD
    """

    if not about_individual_host:
        return False

    iocs = finding.get("indicators_of_compromise", []) or []
    if _safe_len(iocs) == 0:
        return False  # no IOCs → advisory only

    log_lines = finding.get("log_lines", []) or []
    if _safe_len(log_lines) < 3:
        return False  # not enough evidence

    # score_threat now returns (final_score, explanation, raw_score)
    score, _explanation, _raw_score = score_threat(finding)

    # You might want to log this score for transparency
    # but do NOT print here; let the caller decide.
    if score < ISOLATION_SCORE_THRESHOLD:
        return False

    return True
