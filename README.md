# Security Operations Center with Assistant with LLM 

Triage engine: takes an alert, a log or an IOC, enriches it with VirusTotal and AbuseIPDB, finds relevant MITRE ATT&CK techniques via RAG and produces a report with severity and recommended steps.

Python application with AI that triages raw security alerts and logs, transforming them into analyst-ready incident reports with just one click and automating the repetitive first step of a SOC analyst's work. Extracts IOCs and enriches them with threat intelligence from VirusTotal and AbuseIPDB, detects attacker behaviour through 12 Sigma-inspired detection rules, and maps activities to the MITRE ATT&CK framework using RAG with ChromaDB. A local LLM, powered by Ollama, generates reports with severity levels, confidence scores, and incident response recommendations, ensuring that logs never leave the machine. Includes anti-hallucination guardrails, ensuring that the model grounds its responses exclusively in the provided evidence and techniques. Streamlit interface with 26 automated tests.

more detail: https://dot-groovy.github.io/portfolio/project/003

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ollama pull llama3.2:3b
ollama pull nomic-embed-text
Copy-Item .env.example .env              # fill in the API keys
python -m soc_assistant.mitre            # download MITRE ATT&CK 
python -m soc_assistant.rag              # index MITRE ATT&CK 
python -m pytest -v
python -m soc_assistant.cli -f examples\ssh-bruteforce.log --save
streamlit run app.py
```
