from datetime import datetime
from pathlib import Path

from .config import REPORTS_DIR
from .models import Report


def technique_url(technique_id: str) -> str:
    return f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"


def to_markdown(report: Report, enrichment: dict, detections: list[dict] | None = None) -> str:
    malicious = {i.lower() for i in report.malicious_iocs}
    lines = [
        f"# Triage report — severity: {report.severity}",
        f"**Confidence:** {report.confidence}",
        "",
        "## Summary",
        report.summary,
        "",
        "## Detection rules",
    ]
    lines += [f"- **{d['name']}** ({d['technique']}, {d['severity']}): `{d['evidence']}`" for d in detections or []]
    if not detections:
        lines.append("- No rule matched")
    lines += ["", "## Analysed IOCs"]
    for value, info in enrichment.items():
        vt = info.get("virustotal", {})
        ab = info.get("abuseipdb", {})
        flag = " **(malicious)**" if value.lower() in malicious else ""
        lines.append(
            f"- `{value}` ({info['type']}){flag} — VirusTotal malicious: {vt.get('malicious', 'n/a')}"
            f" · AbuseIPDB: {ab.get('abuse_score', 'n/a')}"
        )
    if not enrichment:
        lines.append("- No public IOCs found")
    lines += ["", "## MITRE ATT&CK techniques"]
    lines += [
        f"- **[{t.id}]({technique_url(t.id)}) {t.name}**: {t.justification}" for t in report.mitre_techniques
    ] or ["- None identified"]
    lines += ["", "## Recommended steps"]
    lines += [f"{i}. {s}" for i, s in enumerate(report.recommended_steps, 1)]
    lines += ["", "## Possible false positives"]
    lines += [f"- {f}" for f in report.possible_false_positives] or ["- None"]
    return "\n".join(lines)


def save_markdown(md: str) -> Path:
    REPORTS_DIR.mkdir(exist_ok=True)
    target = REPORTS_DIR / f"report-{datetime.now():%Y%m%d-%H%M%S}.md"
    target.write_text(md, encoding="utf-8")
    return target
