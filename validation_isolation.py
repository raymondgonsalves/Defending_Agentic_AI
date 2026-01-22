"""Validation utilities for LLM threat-hunt output destined for isolation workflows."""

from typing import Any, Dict, List


THREAT_HUNT_OUTPUT_SCHEMA: Dict[str, Any] = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "ThreatHuntOutput",
    "type": "object",
    "additionalProperties": False,
    "required": ["findings"],
    "properties": {
        "findings": {
            "type": "array",
            "maxItems": 50,
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": [
                    "title",
                    "description",
                    "mitre",
                    "log_lines",
                    "confidence",
                    "recommendations",
                    "indicators_of_compromise",
                    "tags",
                    "notes",
                ],
                "properties": {
                    "title": {"type": "string", "maxLength": 200},
                    "description": {"type": "string", "maxLength": 4000},
                    "mitre": {
                        "type": "object",
                        "additionalProperties": False,
                        "required": [
                            "tactic",
                            "technique",
                            "sub_technique",
                            "id",
                            "description",
                        ],
                        "properties": {
                            "tactic": {"type": "string", "maxLength": 200},
                            "technique": {"type": "string", "maxLength": 200},
                            "sub_technique": {"type": "string", "maxLength": 200},
                            "id": {"type": "string", "maxLength": 100},
                            "description": {"type": "string", "maxLength": 1000},
                        },
                    },
                    "log_lines": {
                        "type": "array",
                        "maxItems": 100,
                        "items": {"type": "string", "maxLength": 2000},
                    },
                    "confidence": {
                        "type": "string",
                        "enum": ["Low", "Medium", "High"],
                    },
                    "recommendations": {
                        "type": "array",
                        "maxItems": 20,
                        "items": {"type": "string", "maxLength": 200},
                    },
                    "indicators_of_compromise": {
                        "type": "array",
                        "maxItems": 100,
                        "items": {"type": "string", "maxLength": 500},
                    },
                    "tags": {
                        "type": "array",
                        "maxItems": 20,
                        "items": {"type": "string", "maxLength": 100},
                    },
                    "notes": {"type": "string", "maxLength": 4000},
                },
            },
        }
    },
}


class ThreatHuntValidationError(ValueError):
    """Raised when threat-hunt output fails validation."""


def _ensure_type(value: Any, expected_type: type, path: str) -> None:
    if not isinstance(value, expected_type):
        raise ThreatHuntValidationError(
            f"Validation error at {path}: expected {expected_type.__name__}, got {type(value).__name__}"
        )


def _ensure_max_len(value: str, max_len: int, path: str) -> None:
    if len(value) > max_len:
        raise ThreatHuntValidationError(
            f"Validation error at {path}: string too long (len={len(value)}, max={max_len})"
        )


def _ensure_max_items(value: List[Any], max_items: int, path: str) -> None:
    if len(value) > max_items:
        raise ThreatHuntValidationError(
            f"Validation error at {path}: too many items (len={len(value)}, max={max_items})"
        )


def validate_threat_hunt_output(data: Dict[str, Any]) -> Dict[str, Any]:
    """Validate the LLM threat-hunt output before it is used by the system."""
    path_root = "root"
    _ensure_type(data, dict, path_root)
    if "findings" not in data:
        raise ThreatHuntValidationError('Missing key "findings" at root')

    findings = data["findings"]
    _ensure_type(findings, list, "findings")
    _ensure_max_items(findings, 50, "findings")

    for idx, finding in enumerate(findings):
        base_path = f"findings[{idx}]"
        _ensure_type(finding, dict, base_path)
        required_fields = [
            "title",
            "description",
            "mitre",
            "log_lines",
            "confidence",
            "recommendations",
            "indicators_of_compromise",
            "tags",
            "notes",
        ]
        for field in required_fields:
            if field not in finding:
                raise ThreatHuntValidationError(
                    f"Missing required field '{field}' at {base_path}"
                )

        extra_fields = set(finding.keys()) - set(required_fields)
        if extra_fields:
            raise ThreatHuntValidationError(
                f"Unexpected fields {sorted(extra_fields)} at {base_path}"
            )

        title = finding["title"]
        _ensure_type(title, str, f"{base_path}.title")
        _ensure_max_len(title, 200, f"{base_path}.title")

        description = finding["description"]
        _ensure_type(description, str, f"{base_path}.description")
        _ensure_max_len(description, 4000, f"{base_path}.description")

        mitre = finding["mitre"]
        _ensure_type(mitre, dict, f"{base_path}.mitre")
        mitre_required = ["tactic", "technique", "sub_technique", "id", "description"]
        for mf in mitre_required:
            if mf not in mitre:
                raise ThreatHuntValidationError(f"Missing '{mf}' in {base_path}.mitre")

        extra_mitre = set(mitre.keys()) - set(mitre_required)
        if extra_mitre:
            raise ThreatHuntValidationError(
                f"Unexpected MITRE fields {sorted(extra_mitre)} in {base_path}.mitre"
            )

        for mf, max_len in [
            ("tactic", 200),
            ("technique", 200),
            ("sub_technique", 200),
            ("id", 100),
            ("description", 1000),
        ]:
            _ensure_type(mitre[mf], str, f"{base_path}.mitre.{mf}")
            _ensure_max_len(mitre[mf], max_len, f"{base_path}.mitre.{mf}")

        log_lines = finding["log_lines"]
        _ensure_type(log_lines, list, f"{base_path}.log_lines")
        _ensure_max_items(log_lines, 100, f"{base_path}.log_lines")
        for j, line in enumerate(log_lines):
            _ensure_type(line, str, f"{base_path}.log_lines[{j}]")
            _ensure_max_len(line, 2000, f"{base_path}.log_lines[{j}]")

        confidence = finding["confidence"]
        _ensure_type(confidence, str, f"{base_path}.confidence")
        if confidence not in ("Low", "Medium", "High"):
            raise ThreatHuntValidationError(
                f"Invalid confidence '{confidence}' at {base_path}.confidence (expected Low | Medium | High)"
            )

        recommendations = finding["recommendations"]
        _ensure_type(recommendations, list, f"{base_path}.recommendations")
        _ensure_max_items(recommendations, 20, f"{base_path}.recommendations")
        for j, rec in enumerate(recommendations):
            _ensure_type(rec, str, f"{base_path}.recommendations[{j}]")
            _ensure_max_len(rec, 200, f"{base_path}.recommendations[{j}]")

        iocs = finding["indicators_of_compromise"]
        _ensure_type(iocs, list, f"{base_path}.indicators_of_compromise")
        _ensure_max_items(iocs, 100, f"{base_path}.indicators_of_compromise")
        for j, ioc in enumerate(iocs):
            _ensure_type(ioc, str, f"{base_path}.indicators_of_compromise[{j}]")
            _ensure_max_len(ioc, 500, f"{base_path}.indicators_of_compromise[{j}]")

        tags = finding["tags"]
        _ensure_type(tags, list, f"{base_path}.tags")
        _ensure_max_items(tags, 20, f"{base_path}.tags")
        for j, tag in enumerate(tags):
            _ensure_type(tag, str, f"{base_path}.tags[{j}]")
            _ensure_max_len(tag, 100, f"{base_path}.tags[{j}]")

        notes = finding["notes"]
        _ensure_type(notes, str, f"{base_path}.notes")
        _ensure_max_len(notes, 4000, f"{base_path}.notes")

    return data


def validate_isolation_input(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Wrapper so EXECUTOR.hunt can enforce the same schema before requests."""
    return validate_threat_hunt_output(payload)

