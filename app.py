import json
from datetime import datetime

import streamlit as st

from soc_assistant.config import ABUSEIPDB_API_KEY, LLM_PROVIDER, OLLAMA_MODEL, OPENAI_MODEL, ROOT, VT_API_KEY
from soc_assistant.detections import detect
from soc_assistant.ioc import extract_iocs, is_public_ip
from soc_assistant.models import Report
from soc_assistant.evaluation import case_for_text, matched
from soc_assistant.pipeline import analyse
from soc_assistant.report import save_markdown, technique_url, to_markdown

EXAMPLES_DIR = ROOT / "examples"
NO_EXAMPLE = "(none)"
SEVERITY_COLOURS = {"Informational": "gray", "Low": "blue", "Medium": "orange", "High": "red", "Critical": "violet"}
VT_GUI = {"ipv4": "ip-address", "domain": "domain", "md5": "file", "sha1": "file", "sha256": "file"}


def load_example():
    name = st.session_state.example
    if name != NO_EXAMPLE:
        st.session_state.input = (EXAMPLES_DIR / name).read_text(encoding="utf-8")
    st.session_state.panel_open = False


def load_upload():
    upload = st.session_state.upload
    if upload:
        st.session_state.input = upload.getvalue().decode("utf-8", errors="replace")
    st.session_state.panel_open = False


def close_panel():
    st.session_state.panel_open = False


def store_analysis(text: str, report: Report, enrichment: dict, detections: list[dict]) -> None:
    payload = {
        "text": text,
        "report": report.model_dump(),
        "enrichment": enrichment,
        "detections": detections,
        "time": datetime.now(),
    }
    st.session_state.last_analysis = payload
    st.session_state.analyses_cache[text] = payload


def analysis_for_display(current_text: str) -> dict | None:
    cached = st.session_state.get("analyses_cache", {}).get(current_text)
    if cached:
        return cached
    return st.session_state.get("last_analysis")


def format_json(data) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, sort_keys=True)


def json_block(data) -> None:
    st.code(format_json(data), language="json", height=280)


def ioc_rows(text: str, enrichment: dict, malicious: list[str]) -> list[dict]:
    flagged = {i.lower() for i in malicious}
    rows = []
    for kind, values in extract_iocs(text).items():
        for value in values:
            private = kind == "ipv4" and not is_public_ip(value)
            info = enrichment.get(value, {})
            vt, ab = info.get("virustotal", {}), info.get("abuseipdb", {})
            rows.append({
                "IOC": value,
                "Type": kind,
                "Scope": "private" if private else "public",
                "Flagged by LLM": value.lower() in flagged,
                "VT malicious": vt.get("malicious"),
                "AbuseIPDB score": ab.get("abuse_score"),
                "Country": ab.get("country"),
                "Error": vt.get("error") or ab.get("error"),
                "VirusTotal": None if private else f"https://www.virustotal.com/gui/{VT_GUI[kind]}/{value}",
            })
    return rows


def render_result_panel(result: dict, current_text: str):
    report = Report.model_validate(result["report"])
    enrichment, detections = result["enrichment"], result["detections"]
    md = to_markdown(report, enrichment, detections)

    head, _close = st.columns([6, 1])
    with head:
        colour = SEVERITY_COLOURS[report.severity]
        st.markdown(f"###### :{colour}-background[{report.severity}] · {report.confidence} confidence")
    with _close:
        if st.button("✕", key="panel_close", on_click=close_panel, help="Close"):
            pass

    if result["text"] != current_text:
        st.caption("Result from a previous input. Run Analyse again to refresh.")
    st.info(report.summary)

    graded = case_for_text(result["text"])
    if graded:
        cited = {item.id for item in report.mitre_techniques}
        st.caption(f"Comparison · {graded.filename}")
        accepted = " or ".join(sorted(graded.severities))
        severity_tone = "green" if report.severity in graded.severities else "red"
        st.markdown(f":{severity_tone}-background[Severity] report `{report.severity}` · expected `{accepted}`")
        if not graded.techniques:
            st.markdown(":gray-background[Techniques] report not required · expected none")
        else:
            found = sorted(matched(cited, graded.techniques))
            technique_tone = "green" if len(found) == len(graded.techniques) else "red"
            got = ", ".join(found) if found else "none"
            wanted = ", ".join(sorted(graded.techniques))
            st.markdown(f":{technique_tone}-background[Techniques] report `{got}` · expected `{wanted}`")

    m1, m2 = st.columns(2)
    m3, m4 = st.columns(2)
    m1.metric("Severity", report.severity)
    m2.metric("Confidence", report.confidence)
    m3.metric("Malicious IOCs", len(report.malicious_iocs))
    m4.metric("MITRE techniques", len(report.mitre_techniques))

    response, iocs_tab, mitre_tab, rules_tab, raw_tab = st.tabs(
        ["Response", "IOCs", "MITRE ATT&CK", "Rules", "Raw data"]
    )
    with response:
        st.markdown("**Recommended steps**")
        st.markdown("\n".join(f"{i}. {s}" for i, s in enumerate(report.recommended_steps, 1)) or "None")
        st.markdown("**Possible false positives**")
        st.markdown("\n".join(f"- {f}" for f in report.possible_false_positives) or "None")
    with iocs_tab:
        rows = ioc_rows(result["text"], enrichment, report.malicious_iocs)
        if rows:
            st.dataframe(
                rows,
                hide_index=True,
                width="stretch",
                column_config={
                    "IOC": st.column_config.TextColumn(width="large"),
                    "Error": st.column_config.TextColumn(width="medium"),
                    "VirusTotal": st.column_config.LinkColumn(display_text="open"),
                },
            )
        else:
            st.write("No IOCs found in the input.")
    with mitre_tab:
        for t in report.mitre_techniques:
            st.markdown(f"**[{t.id} · {t.name}]({technique_url(t.id)})**  \n{t.justification}")
        if not report.mitre_techniques:
            st.write("No technique identified.")
    with rules_tab:
        if detections:
            st.dataframe(
                detections,
                hide_index=True,
                width="stretch",
                column_config={
                    "name": st.column_config.TextColumn(width="medium"),
                    "evidence": st.column_config.TextColumn(width="large"),
                },
            )
        else:
            st.write("No rule matched this input.")
    with raw_tab:
        st.markdown("**Report**")
        json_block(report.model_dump())
        st.markdown("**Enrichment**")
        json_block(enrichment)

    d1, d2 = st.columns(2)
    d1.download_button(
        "Download report (.md)",
        md,
        file_name=f"report-{result['time']:%Y%m%d-%H%M%S}.md",
        mime="text/markdown",
        width="stretch",
    )
    if d2.button("Save to reports/", key="panel_save", width="stretch"):
        st.success(f"Saved to {save_markdown(md)}")


st.set_page_config(page_title="Triage", layout="wide")
st.markdown(
    """
<style>
div[data-testid="stTextArea"] textarea { font-size: 1.05rem !important; line-height: 1.5 !important; }
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploader"] {
    margin-top: 0.2rem !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"],
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] {
    border: none !important;
    background: transparent !important;
    min-height: 0 !important;
    padding: 0 !important;
    margin: 0 !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] > div,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] > div {
    border: none !important;
    background: transparent !important;
    min-height: 0 !important;
    padding: 0 !important;
    margin: 0 !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] svg,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] svg,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] > div:not(:has(button)),
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] > div:not(:has(button)),
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] > div > svg,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] > div > svg,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] > div > span,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] > div > span,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] > div > p,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] > div > p {
    display: none !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] small,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] small {
    display: none !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stCaptionContainer"] {
    margin-top: 0.15rem !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stCaptionContainer"] p {
    font-size: 0.68rem !important;
    line-height: 1.35 !important;
    opacity: 0.85 !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] button,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] button {
    display: inline-flex !important;
    visibility: visible !important;
    align-items: center !important;
    justify-content: center !important;
    min-height: 2.15rem !important;
    padding: 0.35rem 0.85rem !important;
    font-size: 0.875rem !important;
    font-weight: 600 !important;
    border-radius: 0.4rem !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] button p,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] button p {
    margin: 0 !important;
    font-size: 0 !important;
    line-height: 0 !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderDropzone"] button p::after,
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploadDropzone"] button p::after {
    content: "Upload";
    font-size: 0.875rem !important;
    font-weight: 600 !important;
    line-height: 1.2 !important;
}
section[data-testid="stSidebar"] div.st-key-sidebar_upload [data-testid="stFileUploaderFileName"] {
    font-size: 0.7rem !important;
    margin-top: 0.25rem !important;
}
div[data-testid="stCode"] pre, div[data-testid="stCode"] code { font-size: 0.65rem !important; line-height: 1.25 !important; }
div.st-key-action_bar { margin: 0.75rem 0 0.25rem 0 !important; max-width: 22rem !important; }
div.st-key-run_analyse button,
div.st-key-show_analysis button {
    min-height: 2.15rem !important;
    font-size: 0.875rem !important;
    font-weight: 600 !important;
    border-radius: 0.4rem !important;
    padding: 0.35rem 0.85rem !important;
}
div.st-key-run_analyse button {
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.1) !important;
}
div.st-key-run_analyse button:disabled {
    opacity: 0.55 !important;
    box-shadow: none !important;
}
div.st-key-show_analysis button {
    background-color:
    color:
    border-color:
}
div.st-key-show_analysis button:hover {
    background-color:
    border-color:
    color:
}
div.st-key-show_analysis button:disabled {
    background-color: rgba(128,128,128,0.35) !important;
    border-color: transparent !important;
    color: rgba(255,255,255,0.7) !important;
}
div.st-key-backdrop_dismiss {
    position: fixed !important;
    inset: 0 !important;
    z-index: 999 !important;
    width: 100vw !important;
    height: 100vh !important;
    margin: 0 !important;
    padding: 0 !important;
}
div.st-key-backdrop_dismiss button {
    width: 100% !important;
    height: 100% !important;
    min-height: 100vh !important;
    background: rgba(15, 23, 42, 0.45) !important;
    border: none !important;
    border-radius: 0 !important;
    cursor: default !important;
}
div.st-key-results_panel {
    position: fixed !important;
    top: 0 !important;
    right: 0 !important;
    width: min(520px, 94vw) !important;
    height: 100vh !important;
    max-height: 100vh !important;
    overflow-y: auto !important;
    overflow-x: hidden !important;
    z-index: 1000 !important;
    background: var(--background-color,
    border-left: 1px solid rgba(128, 128, 128, 0.35) !important;
    box-shadow: -8px 0 32px rgba(0, 0, 0, 0.25) !important;
    padding: 0.85rem 0.95rem 1.5rem !important;
    font-size: 0.78rem !important;
    line-height: 1.45 !important;
}
div.st-key-results_panel * {
    text-overflow: clip !important;
}
div.st-key-results_panel p,
div.st-key-results_panel li,
div.st-key-results_panel span,
div.st-key-results_panel [data-testid="stMarkdownContainer"] {
    font-size: 0.78rem !important;
    white-space: normal !important;
    overflow-wrap: anywhere !important;
    word-break: break-word !important;
}
div.st-key-results_panel [data-testid="stAlert"] {
    font-size: 0.76rem !important;
}
div.st-key-results_panel [data-testid="stCaptionContainer"] {
    font-size: 0.7rem !important;
}
div.st-key-results_panel h6 {
    font-size: 0.82rem !important;
    margin: 0 0 0.35rem 0 !important;
}
div.st-key-results_panel [data-testid="stMetricLabel"] p {
    font-size: 0.68rem !important;
    white-space: normal !important;
    overflow: visible !important;
}
div.st-key-results_panel [data-testid="stMetricValue"] {
    font-size: 0.88rem !important;
}
div.st-key-results_panel [data-testid="stTabs"] button {
    font-size: 0.68rem !important;
    white-space: normal !important;
    text-overflow: clip !important;
    overflow: visible !important;
    line-height: 1.25 !important;
    min-height: 2rem !important;
    height: auto !important;
    padding: 0.3rem 0.45rem !important;
}
div.st-key-results_panel [data-testid="stTabs"] button p {
    font-size: 0.68rem !important;
    white-space: normal !important;
}
div.st-key-results_panel button {
    font-size: 0.72rem !important;
    white-space: normal !important;
    text-overflow: clip !important;
    line-height: 1.25 !important;
    min-height: 2rem !important;
    height: auto !important;
    padding: 0.35rem 0.5rem !important;
}
div.st-key-results_panel [data-testid="stDataFrame"] td,
div.st-key-results_panel [data-testid="stDataFrame"] th {
    font-size: 0.7rem !important;
    white-space: normal !important;
    text-overflow: clip !important;
    overflow: visible !important;
    word-break: break-word !important;
    max-width: none !important;
}
div.st-key-results_panel [data-testid="stCode"] pre,
div.st-key-results_panel [data-testid="stCode"] code,
div.st-key-results_panel [data-testid="stCode"] span {
    font-size: 0.62rem !important;
    line-height: 1.45 !important;
    white-space: pre !important;
    overflow-wrap: normal !important;
    word-break: normal !important;
}
</style>
""",
    unsafe_allow_html=True,
)

with st.sidebar:
    st.header("Configuration")
    model = OPENAI_MODEL if LLM_PROVIDER == "openai" else OLLAMA_MODEL
    st.markdown(f"**LLM:** {LLM_PROVIDER} · `{model}`")
    st.markdown(f"**VirusTotal:** {':green[configured]' if VT_API_KEY else ':red[no key]'}")
    st.markdown(f"**AbuseIPDB:** {':green[configured]' if ABUSEIPDB_API_KEY else ':red[no key]'}")
    if not (VT_API_KEY or ABUSEIPDB_API_KEY):
        st.warning("No threat intelligence keys in `.env`: IOCs will not be enriched.")
    if LLM_PROVIDER == "openai":
        st.info("Inputs are sent to OpenAI. Use Ollama for sensitive data.")

    st.divider()
    examples = [NO_EXAMPLE] + sorted(p.name for p in EXAMPLES_DIR.iterdir() if p.is_file())
    st.selectbox("Load an example", examples, key="example", on_change=load_example)
    with st.container(key="sidebar_upload"):
        st.file_uploader(
            "Upload log file",
            type=["txt", "log", "json", "csv"],
            key="upload",
            on_change=load_upload,
            label_visibility="collapsed",
        )
        st.caption("10 MB · TXT, LOG, JSON, CSV · alert/log text")

st.markdown(
    '<p style="font-size:1.5rem;font-weight:600;margin:0 0 0.35rem 0;">Alert, log or IOC</p>',
    unsafe_allow_html=True,
)
text = st.text_area(
    "Alert, log or IOC",
    key="input",
    height=220,
    label_visibility="collapsed",
    placeholder="Paste a SIEM/EDR alert, raw log lines or a list of IOCs...",
)

if text.strip():
    preview_iocs = extract_iocs(text)
    preview_hits = detect(text)
    c1, c2 = st.columns(2)
    c1.metric("IOCs extracted", sum(len(v) for v in preview_iocs.values()))
    c2.metric("Rule hits", len(preview_hits))
    if preview_hits:
        st.dataframe(preview_hits, hide_index=True, width="stretch")

if "result" in st.session_state and "last_analysis" not in st.session_state:
    legacy = st.session_state.result
    if isinstance(legacy.get("report"), Report):
        legacy = {**legacy, "report": legacy["report"].model_dump()}
    st.session_state.last_analysis = legacy
    del st.session_state.result
if "analyses_cache" not in st.session_state:
    st.session_state.analyses_cache = {}

has_result = st.session_state.get("last_analysis") is not None
run_analyse = False
with st.container(key="action_bar"):
    if has_result:
        btn_run, btn_show = st.columns(2, gap="small")
        with btn_run:
            run_analyse = st.button(
                "Analyse",
                type="primary",
                disabled=not text.strip(),
                width="stretch",
                key="run_analyse",
            )
        with btn_show:
            if st.button("Show analysis", width="stretch", key="show_analysis"):
                st.session_state.panel_open = True
    else:
        run_analyse = st.button(
            "Analyse",
            type="primary",
            disabled=not text.strip(),
            key="run_analyse",
        )

if run_analyse:
    with st.status("Extracting, enriching, searching and asking...") as status:
        try:
            report, enrichment, detections = analyse(text)
        except Exception as e:
            status.update(label="Analysis failed", state="error")
            st.error(f"{e}\n\nCheck that Ollama is running (`ollama list`) or that the OpenAI key is valid.")
            st.stop()
        status.update(label="Analysis complete", state="complete")
    store_analysis(text, report, enrichment, detections)
    st.session_state.panel_open = True

display = analysis_for_display(text)
if st.session_state.get("panel_open") and display:
    st.button(" ", key="backdrop_dismiss", on_click=close_panel)
    with st.container(key="results_panel"):
        render_result_panel(display, text)