# Triage evaluation

Fill in after running `python -m soc_assistant.cli -f examples\<case>` with each model.

| Case | Expected severity | Ollama (`llama3.2:3b`) | Other model | MITRE correct? | Notes |
|---|---|---|---|---|---|
| ssh-bruteforce.log | High / Critical | Medium (confidence Low), ~7 min on CPU | | Partial: T1021.004 yes, T1110 no | No TI keys at the time; ignored the successful login after the failures |
| powershell-suspicious.txt | Critical | | | | |
| benign-ip.txt | Informational | | | | |
| windows-failed-logon.txt | Medium / High | | | | |
| recon-whoami.txt | Medium | | | | |
