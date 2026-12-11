import sys
from dataclasses import dataclass

import typer

from .config import ROOT
from .detections import detect

EXAMPLES = ROOT / "examples"
RESULTS = ROOT / "evaluation-results.md"


@dataclass(frozen=True)
class GoldCase:
    filename: str
    techniques: frozenset[str]
    severities: frozenset[str]


CASES = (
    GoldCase("powershell-suspicious.txt", frozenset({"T1059.001", "T1204.002", "T1105"}), frozenset({"High", "Critical"})),
    GoldCase("ssh-bruteforce.log", frozenset({"T1110", "T1078"}), frozenset({"High", "Critical"})),
    GoldCase("windows-failed-logon.txt", frozenset({"T1110"}), frozenset({"Medium", "High"})),
    GoldCase("recon-whoami.txt", frozenset({"T1087"}), frozenset({"Medium", "High"})),
    GoldCase("benign-ip.txt", frozenset(), frozenset({"Informational", "Low"})),
)


@dataclass
class Check:
    name: str
    passed: bool | None
    detail: str
    hit: int | None = None
    total: int | None = None


def covers(found: set[str], expected: str) -> bool:
    return any(item == expected or item.startswith(f"{expected}.") for item in found)


def matched(found: set[str], expected: frozenset[str]) -> set[str]:
    return {item for item in expected if covers(found, item)}


def rule_check(found: set[str], case: GoldCase) -> Check:
    got = matched(found, case.techniques)
    missing = case.techniques - got
    if not case.techniques:
        passed = not found
        detail = "no rule, as expected" if passed else f"unexpected rules: {', '.join(sorted(found))}"
    else:
        passed = not missing
        detail = f"{len(got)}/{len(case.techniques)}"
        if missing:
            detail += f", missing {', '.join(sorted(missing))}"
    return Check("rules", passed, detail, len(got), len(case.techniques))


def retrieval_check(found: set[str], case: GoldCase) -> Check:
    if not case.techniques:
        return Check("retrieval", None, "no required technique")
    got = matched(found, case.techniques)
    missing = case.techniques - got
    detail = f"{len(got)}/{len(case.techniques)}"
    if missing:
        detail += f", missing {', '.join(sorted(missing))}"
    return Check("retrieval", not missing, detail, len(got), len(case.techniques))


def context_check(retrieved: set[str], rules: set[str], case: GoldCase) -> Check:
    if not case.techniques:
        return Check("context", None, "no required technique")
    found = retrieved | rules
    got = matched(found, case.techniques)
    missing = case.techniques - got
    detail = f"{len(got)}/{len(case.techniques)}"
    if missing:
        detail += f", missing {', '.join(sorted(missing))}"
    elif case.techniques - matched(retrieved, case.techniques):
        detail += "; supplied by the rules"
    return Check("context", not missing, detail, len(got), len(case.techniques))


def report_check(severity: str, techniques: set[str], case: GoldCase) -> list[Check]:
    severity_ok = severity in case.severities
    accepted = ", ".join(sorted(case.severities))
    checks = [Check("severity", severity_ok, f"{severity}; accepted {accepted}")]
    if not case.techniques:
        checks.append(Check("report techniques", None, "no required technique"))
    else:
        got = matched(techniques, case.techniques)
        missing = case.techniques - got
        detail = f"{len(got)}/{len(case.techniques)}"
        if missing:
            detail += f", missing {', '.join(sorted(missing))}"
        checks.append(Check("report techniques", not missing, detail))
    return checks


def _ids(rows: list[dict], key: str = "technique") -> set[str]:
    return {row[key] for row in rows}


def evaluate_case(case: GoldCase, text: str, search=None, analyse=None) -> list[Check]:
    rules = _ids(detect(text))
    checks = [rule_check(rules, case)]
    hits = None
    retrieved: set[str] = set()
    if search is None:
        checks.append(Check("retrieval", None, "not run"))
    else:
        try:
            hits = search(text)
            retrieved = _ids(hits, "id")
            checks.append(retrieval_check(retrieved, case))
        except Exception as error:
            checks.append(Check("retrieval", None, f"skipped: {error}"))
    if search is not None or rules:
        checks.append(context_check(retrieved, rules, case))
    if analyse is None:
        checks.append(Check("severity", None, "not run"))
        checks.append(Check("report techniques", None, "not run"))
        return checks
    try:
        report, _, _ = analyse(text, hits)
    except Exception as error:
        checks.append(Check("severity", None, f"skipped: {error}"))
        checks.append(Check("report techniques", None, f"skipped: {error}"))
        return checks
    cited = {item.id for item in report.mitre_techniques}
    checks.extend(report_check(report.severity, cited, case))
    return checks


def evaluate(with_llm: bool = False) -> list[tuple[GoldCase, list[Check]]]:
    search = None
    analyse = None
    if with_llm:
        from .pipeline import analyse as run_analyse
        from .pipeline import retrieve

        def search(text, _retrieve=retrieve):
            return _retrieve(text)

        def analyse(text, hits=None, _run=run_analyse):
            return _run(text, retrieval=hits)

    else:
        try:
            from .rag import search as rag_search
        except Exception:
            rag_search = None

        def search(text, _rag=rag_search):
            if _rag is None:
                raise RuntimeError("ChromaDB is not available")
            return _rag(text, k=6, original_text=text)

    rows = []
    for case in CASES:
        text = (EXAMPLES / case.filename).read_text(encoding="utf-8")
        rows.append((case, evaluate_case(case, text, search=search, analyse=analyse)))
    return rows


def case_for_text(text: str) -> GoldCase | None:
    current = text.strip()
    for case in CASES:
        saved = (EXAMPLES / case.filename).read_text(encoding="utf-8").strip()
        if saved == current:
            return case
    return None


def summary(rows: list[tuple[GoldCase, list[Check]]]) -> dict:
    def ratio(name: str) -> tuple[int, int]:
        hit = total = 0
        for _, checks in rows:
            for check in checks:
                if check.name == name and check.total:
                    hit += check.hit or 0
                    total += check.total
        return hit, total

    failures = [
        (case.filename, check.detail)
        for case, checks in rows
        for check in checks
        if check.name == "retrieval" and check.passed is False
    ]
    return {"retrieval": ratio("retrieval"), "context": ratio("context"), "failures": failures}


def to_markdown(rows: list[tuple[GoldCase, list[Check]]], with_llm: bool) -> str:
    mode = "pipeline retrieval and the report" if with_llm else "raw-text retrieval only; the report was not scored"
    lines = [
        "# Evaluation results",
        "",
        "Scored against the gold cases in `soc_assistant/evaluation.py`. Nothing here is filled in by hand.",
        "",
        f"Mode: {mode}.",
        "",
        "Retrieval is the MITRE search before rule techniques are added. It combines the vector search with a word search. A sub-technique counts for its parent, so `T1110.001` covers `T1110`.",
        "Context is what the model is allowed to cite: the search result plus the techniques from the rules. This is the recall of the dossier, not of the search alone.",
        "Severity and report techniques are scored only with `--llm`. Confidence and the written steps are not scored: there is no single correct sentence.",
        "",
        "| Case | Check | Result | Detail |",
        "|---|---|---|---|",
    ]
    for case, checks in rows:
        for check in checks:
            result = "skip" if check.passed is None else "pass" if check.passed else "fail"
            lines.append(f"| {case.filename} | {check.name} | {result} | {check.detail} |")
    passed = [check for _, checks in rows for check in checks if check.passed is True]
    failed = [check for _, checks in rows for check in checks if check.passed is False]
    skipped = [check for _, checks in rows for check in checks if check.passed is None]

    def ratio(name: str) -> str:
        hit = total = 0
        for _, checks in rows:
            for check in checks:
                if check.name == name and check.total:
                    hit += check.hit or 0
                    total += check.total
        return f"{hit}/{total}" if total else "n/a"

    lines += [
        "",
        f"Retrieval recall {ratio('retrieval')}. Context recall {ratio('context')}.",
        f"Passed {len(passed)}, failed {len(failed)}, skipped {len(skipped)}.",
    ]
    return "\n".join(lines) + "\n"


def main(llm: bool = typer.Option(False, "--llm", help="Also score the report. Runs the model once per case.")):
    rows = evaluate(with_llm=llm)
    report = to_markdown(rows, llm)
    RESULTS.write_text(report, encoding="utf-8")
    sys.stdout.write(report)
    failed = any(check.passed is False for _, checks in rows for check in checks)
    raise typer.Exit(code=1 if failed else 0)


if __name__ == "__main__":
    typer.run(main)
