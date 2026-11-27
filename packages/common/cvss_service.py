"""CVSS v4.0 Vulnerability Scoring Engine and CWE Mapping Service.

Complies with FIRST Common Vulnerability Scoring System v4.0 specification.
Uses the official maintained `cvss` library (CVSS4).
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from cvss import CVSS4

CVSS_SEVERITY_BANDS = {
    "None": (0.0, 0.0),
    "Low": (0.1, 3.9),
    "Medium": (4.0, 6.9),
    "High": (7.0, 8.9),
    "Critical": (9.0, 10.0),
}


def _load_cwe_mappings() -> Dict[str, Any]:
    json_path = Path(__file__).parent / "cvss_vectors.json"
    if not json_path.exists():
        return {}
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data.get("mappings", {})


_CWE_MAPPINGS: Dict[str, Any] = _load_cwe_mappings()


def calculate_cvss4(vector: str) -> Tuple[float, str]:
    """Calculate CVSS v4.0 base score and severity band using the maintained cvss library.

    Args:
        vector: Full CVSS v4.0 vector string (must start with 'CVSS:4.0/').

    Returns:
        Tuple of (base_score: float, severity_band: str).

    Raises:
        ValueError: If the vector string is invalid or not a CVSS v4.0 vector.
    """
    if not vector or not isinstance(vector, str):
        raise ValueError("CVSS vector must be a non-empty string")
    clean_vec = vector.strip()
    if not clean_vec.startswith("CVSS:4.0/"):
        raise ValueError(f"Vector must start with 'CVSS:4.0/', got: {clean_vec[:15]}")

    try:
        c = CVSS4(clean_vec)
        score = float(c.base_score)
        severities = c.severities()
        severity = severities[0] if severities else get_severity_from_score(score)
        return score, severity
    except Exception as e:
        raise ValueError(f"Invalid CVSS v4.0 vector: {e}") from e


def get_severity_from_score(score: float) -> str:
    """Determine standard FIRST severity band from numeric score."""
    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    elif score >= 0.1:
        return "Low"
    return "None"


def get_cwe_cvss4_mapping(cwe_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Retrieve reviewed base CVSS v4.0 vector and verified score for a CWE.

    Returns:
        Dict with keys {'vector', 'score', 'severity', 'name'}, or None if unmapped.
    """
    if not cwe_id:
        return None
    cwe_norm = cwe_id.strip().upper()
    mapping = _CWE_MAPPINGS.get(cwe_norm)
    if not mapping:
        return None
    # Verify score with cvss library dynamically
    score, severity = calculate_cvss4(mapping["vector"])
    return {
        "cwe_id": cwe_norm,
        "name": mapping.get("name", ""),
        "vector": mapping["vector"],
        "score": score,
        "severity": severity,
    }


def format_cvss_display(
    score: Optional[float],
    severity: str,
    source: str = "ESTIMATED",
    vector: Optional[str] = None
) -> str:
    """Format CVSS presentation for UI and reports."""
    if score is None or vector is None:
        return "Not rated"
    src_label = "REVIEWED" if source == "REVIEWED" else "ESTIMATED"
    return f"[Score: {score:.1f} {severity.upper()} - {src_label}]"
