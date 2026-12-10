# SOC (Security Operations Center) Assistant with LLM (Large Language Model)

Tier-1 triage engine: takes an alert, a log or an IOC (Indicator of Compromise), enriches it with VirusTotal and AbuseIPDB, finds relevant MITRE ATT&CK techniques via RAG (Retrieval-Augmented Generation) and produces a report with severity and recommended steps.

## Structure

```text
soc/
├── soc_assistant/       ← assistant code (Python package)
│   ├── config.py        ← settings from .env
│   ├── ioc.py           ← IOC extraction (IPs, domains, hashes)
│   ├── detections.py    ← behaviour rules mapped to MITRE (run before the LLM)
│   ├── enrichment.py    ← VirusTotal + AbuseIPDB, with cache
│   ├── mitre.py         ← MITRE ATT&CK download and parsing
│   ├── rag.py           ← embeddings + ChromaDB, hybrid search
│   ├── llm.py           ← Ollama / OpenAI
│   ├── models.py        ← report format
│   ├── prompts.py       ← LLM instructions
│   ├── severity.py      ← minimum severity rules
│   ├── pipeline.py      ← ties everything together
│   ├── report.py        ← Markdown report
│   └── cli.py           ← command line
├── examples/            ← test alerts and logs
├── tests/               ← automated tests (pytest)
├── data/                ← MITRE ATT&CK, ChromaDB and cache (not in Git)
├── reports/             ← generated reports (not in Git)
├── app.py               ← web interface (Streamlit)
├── evaluation.md        ← triage quality table
├── .env.example         ← configuration template
└── requirements.txt
```

## How the MITRE search works

1. The LLM summarises the alert in one English sentence.
2. Hybrid search in ChromaDB: techniques whose name appears in the alert (e.g. "PowerShell") + the closest ones by vector.
3. Techniques found by the behaviour rules in `detections.py` are always added to that list.
4. The LLM may only cite techniques from that list; the code removes any others, adds rule techniques it missed, and drops "malicious IOCs" that are not in the input.
5. Rule hits and threat intelligence set a minimum severity the LLM cannot go below.

## Known limitations

- With `llama3.2:3b` on CPU (8 GB RAM) each analysis takes several minutes and quality is limited (severity sometimes underestimated). With `LLM_PROVIDER=openai` or a PC with a GPU, results improve a lot.
- Without `VT_API_KEY` and `ABUSEIPDB_API_KEY` in `.env` there is no reputation enrichment and no TI-based minimum severity.

## Quick start

Requires Python 3.12 and [Ollama](https://ollama.com/download).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ollama pull llama3.2:3b
ollama pull nomic-embed-text
Copy-Item .env.example .env              # fill in the API keys
python -m soc_assistant.mitre            # download MITRE ATT&CK (once)
python -m soc_assistant.rag              # index MITRE ATT&CK (once)
python -m pytest -v
python -m soc_assistant.cli -f examples\ssh-bruteforce.log --save
streamlit run app.py
```
