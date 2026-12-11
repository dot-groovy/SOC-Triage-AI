import json

from pydantic import ValidationError

from .detections import detect
from .enrichment import enrich
from .ioc import extract_iocs, refang
from .llm import generate
from .models import MitreTechnique, Report
from .prompts import SEARCH_SCHEMA, SEARCH_SYSTEM, SYSTEM, build_request
from .rag import get_techniques, search
from .severity import apply_minimum, minimum_severity


def describe_behaviour(text: str) -> str:
    answer = generate(SEARCH_SYSTEM, f"<input>\n{text}\n</input>", schema=SEARCH_SCHEMA)
    try:
        return json.loads(answer)["description"]
    except (json.JSONDecodeError, KeyError):
        return text


def _generate_report(request: str, attempts: int = 2) -> Report:
    for attempt in range(attempts):
        answer = generate(SYSTEM, request, schema=Report.model_json_schema())
        try:
            return Report.model_validate_json(answer)
        except ValidationError:
            if attempt == attempts - 1:
                raise RuntimeError(f"The LLM returned an invalid report:\n{answer[:500]}")


def retrieve(text: str) -> list[dict]:
    return search(describe_behaviour(text), k=6, original_text=text)


def analyse(text: str, retrieval: list[dict] | None = None) -> tuple[Report, dict, list[dict]]:
    iocs = extract_iocs(text)
    enrichment = enrich(iocs)
    detections = detect(text)

    if retrieval is None:
        retrieval = retrieve(text)
    context = list(retrieval)
    known = {c["id"] for c in context}
    context += get_techniques([d["technique"] for d in detections if d["technique"] not in known])

    report = _generate_report(build_request(text, enrichment, context, detections))

    names = {c["id"]: c["name"] for c in context}
    report.mitre_techniques = [t for t in report.mitre_techniques if t.id in names]
    cited = {t.id for t in report.mitre_techniques}
    for d in detections:
        if d["technique"] in names and d["technique"] not in cited:
            report.mitre_techniques.append(
                MitreTechnique(id=d["technique"], name=names[d["technique"]], justification=f"Rule: {d['name']}")
            )
            cited.add(d["technique"])

    all_iocs = {v.lower() for values in iocs.values() for v in values}
    report.malicious_iocs = [i for i in report.malicious_iocs if refang(i).lower() in all_iocs]
    report.severity = apply_minimum(report.severity, minimum_severity(enrichment, detections))

    return report, enrichment, detections
