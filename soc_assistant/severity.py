from .models import LEVELS


def minimum_severity(enrichment: dict, detections: list[dict] | None = None) -> str:
    minimum = "Informational"
    for info in enrichment.values():
        vt_malicious = info.get("virustotal", {}).get("malicious", 0)
        abuse_score = info.get("abuseipdb", {}).get("abuse_score", 0)
        if vt_malicious >= 5 or abuse_score >= 75:
            minimum = apply_minimum(minimum, "High")
        elif vt_malicious >= 1 or abuse_score >= 25:
            minimum = apply_minimum(minimum, "Medium")
    for d in detections or []:
        minimum = apply_minimum(minimum, d["severity"])
    return minimum


def apply_minimum(severity: str, minimum: str) -> str:
    return minimum if LEVELS.index(severity) < LEVELS.index(minimum) else severity
