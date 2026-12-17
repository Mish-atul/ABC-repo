"""Explainable environment labels. A hostname token is a hint, never proof; Unknown is a valid answer."""

import re
from typing import Any

TOKENS = {
    "UAT": {"uat", "preprod", "staging", "stage", "stg"},
    "QA": {"qa"},
    "Development": {"dev", "develop", "development"},
    "Testing": {"test", "testing", "tst"},
    "Sandbox": {"sandbox", "sbx", "demo"},
    "Production": {"prod", "production"},
}
BANNER = re.compile(
    r"\b(uat|qa|development|test(?:ing)?|sandbox|staging|production)\s+(?:environment|server|site|instance)\b",
    re.I,
)


def _label(token: str) -> str | None:
    return next((label for label, words in TOKENS.items() if token in words), None)


def classify_environment(host: str, title: str = "", text: str = "") -> dict[str, Any]:
    signals: list[dict[str, str]] = []
    # The top-level domain is a registry, not a label the owner chose: example.dev is not "Development".
    chosen = host.lower().rpartition(".")[0] or host.lower()
    for token in re.split(r"[.\-_]", re.sub(r"\d+", "", chosen)):
        label = _label(token)
        if label:
            signals.append({"signal": f"hostname token '{token}'", "suggests": label, "weight": "weak"})
    for source, value in (("page title", title), ("page banner", text)):
        hit = BANNER.search(value)
        label = _label(hit.group(1).lower()) if hit else None
        if hit and label:
            signals.append({"signal": f"{source} '{hit.group()}'", "suggests": label, "weight": "strong"})

    labels = {s["suggests"] for s in signals}
    if len(labels) != 1:
        return {"environment": "Unknown", "confidence": "Unverified", "signals": signals}
    strong = any(s["weight"] == "strong" for s in signals)
    confidence = "High" if strong and len(signals) > 1 else "Medium" if strong else "Low"
    return {"environment": labels.pop(), "confidence": confidence, "signals": signals}
