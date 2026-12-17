"""Transparent risk estimate. Confidence is reported beside the score and never lowers it silently."""

import json
from functools import lru_cache
from typing import Any

from ..config import ROOT

SEVERITY_WITHOUT_CVSS = {"Critical": 0.95, "High": 0.75, "Medium": 0.5, "Low": 0.25, "Informational": 0.05}


@lru_cache
def weights() -> dict[str, Any]:
    config = json.loads((ROOT / "config" / "risk.json").read_text(encoding="utf-8"))
    total = sum(config["weights"].values())
    if total != 100 or any(w < 0 for w in config["weights"].values()):
        raise ValueError("Risk weights must be zero or more and add up to 100")
    return config


def band(score: float) -> str:
    return next(name for name, limit in weights()["bands"] if score >= limit)


def estimate(
    *,
    cvss: float | None,
    severity: str,
    epss: float | None,
    kev: bool,
    criticality: str,
    live_verified: bool,
    dependents: int,
    applicability: str,
    confidence: str,
) -> dict[str, Any]:
    """Every factor is between 0 and 1. A missing input uses a stated neutral value and is listed."""
    config = weights()
    missing = []
    if cvss is None:
        missing.append("CVSS score; the severity label was used instead")
    if epss is None and not kev:
        missing.append("EPSS score; exploitation counted as 0")
    level = config["criticality_values"].get(criticality)
    if level is None:
        missing.append(f"Asset criticality; {config['unset_criticality']} was used")
    if not live_verified:
        missing.append("A live observation of the asset; exposure counted as 0.5")
    factors = {
        "severity": cvss / 10 if cvss is not None else SEVERITY_WITHOUT_CVSS.get(severity, 0.5),
        "exploitation": 1.0 if kev else (epss or 0.0),
        "asset_criticality": level if level is not None else config["unset_criticality"],
        "exposure": 1.0 if live_verified else 0.5,
        "dependency": min(dependents / config["dependency_full_at"], 1.0),
    }
    parts = {name: round(value * config["weights"][name], 2) for name, value in factors.items()}
    score = round(sum(parts.values()), 1)
    uncertain = applicability == "needs_verification" or confidence in ("Low", "Unverified")
    return {
        "score": score,
        "band": band(score),
        "formula_version": config["version"],
        "factors": {k: round(v, 3) for k, v in factors.items()},
        "weights": config["weights"],
        "contributions": parts,
        "missing": missing,
        "confidence": confidence,
        # High impact with weak evidence goes to its own queue instead of sinking in the list.
        "validation_priority": uncertain and score >= 50,
    }
