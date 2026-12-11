# Security Operations Center with Assistant with LLM 

Triage engine: takes an alert, a log or an IOC, enriches it with VirusTotal and AbuseIPDB, detects attacker behaviour with fixed rules, finds related MITRE ATT&CK techniques with RAG, and produces a triage report with severity and recommended steps. An Evaluation process then checks whether the severity and the MITRE techniques in that report are correct.

Python application with AI that triages raw security alerts and logs, transforming them into analyst-ready triage reports with just one click and automating the repetitive first step of a SOC analyst's work. It extracts indicators and enriches them with threat intelligence from VirusTotal and AbuseIPDB, detects attacker behaviour with 12 fixed rules linked to MITRE ATT&CK, and searches with RAG for related techniques in a local index stored in ChromaDB. A local model, running on Ollama, writes the severity, the confidence and the recommended response steps, and the log stays on the machine. The code removes techniques and indicators that are not in the alert and does not let the severity fall below what the rules and the sources have already shown. To calibrate the result and measure precision, the Evaluation process checks whether the severity and the MITRE techniques in the report are correct. Streamlit interface with 38 automated tests.

more detail: https://dot-groovy.github.io/portfolio/project/003


## How the MITRE search works

1. The model writes one or two English sentences describing the attacker behaviour visible in the alert. That sentence is only for the search.
2. The search runs in the local ChromaDB index. It keeps a technique whose name is written in the alert, the closest techniques by vector, and the techniques whose description shares the alert's words. The vector list and the word list are merged into one.
3. Any technique found by the 12 rules in detections.py is added when the search did not already return it.
4. The model may cite only techniques from that list. The code removes any other technique, puts back a rule technique the model left out, and drops a malicious indicator that was not in the alert.
5. The rules and the threat intelligence set a minimum severity. The model may go higher. It cannot go lower.

```
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
ollama pull llama3.2:3b
ollama pull nomic-embed-text
Copy-Item .env.example .env              # fill in the API keys
python -m soc_assistant.mitre            # download MITRE ATT&CK 
python -m soc_assistant.rag              # index MITRE ATT&CK 
python -m pytest -v
python -m soc_assistant.evaluation
python -m soc_assistant.evaluation --llm   # also scores the model report
python -m soc_assistant.cli -f examples\ssh-bruteforce.log --save
streamlit run app.py
```
