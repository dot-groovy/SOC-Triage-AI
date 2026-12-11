# Evaluation results

Scored against the gold cases in `soc_assistant/evaluation.py`. Nothing here is filled in by hand.

Mode: raw-text retrieval only; the report was not scored.

Retrieval is the MITRE search before rule techniques are added. It combines the vector search with a word search. A sub-technique counts for its parent, so `T1110.001` covers `T1110`.
Context is what the model is allowed to cite: the search result plus the techniques from the rules. This is the recall of the dossier, not of the search alone.
Severity and report techniques are scored only with `--llm`. Confidence and the written steps are not scored: there is no single correct sentence.

| Case | Check | Result | Detail |
|---|---|---|---|
| powershell-suspicious.txt | rules | pass | 3/3 |
| powershell-suspicious.txt | retrieval | fail | 1/3, missing T1105, T1204.002 |
| powershell-suspicious.txt | context | pass | 3/3; supplied by the rules |
| powershell-suspicious.txt | severity | skip | not run |
| powershell-suspicious.txt | report techniques | skip | not run |
| ssh-bruteforce.log | rules | pass | 2/2 |
| ssh-bruteforce.log | retrieval | fail | 1/2, missing T1078 |
| ssh-bruteforce.log | context | pass | 2/2; supplied by the rules |
| ssh-bruteforce.log | severity | skip | not run |
| ssh-bruteforce.log | report techniques | skip | not run |
| windows-failed-logon.txt | rules | pass | 1/1 |
| windows-failed-logon.txt | retrieval | pass | 1/1 |
| windows-failed-logon.txt | context | pass | 1/1 |
| windows-failed-logon.txt | severity | skip | not run |
| windows-failed-logon.txt | report techniques | skip | not run |
| recon-whoami.txt | rules | pass | 1/1 |
| recon-whoami.txt | retrieval | fail | 0/1, missing T1087 |
| recon-whoami.txt | context | pass | 1/1; supplied by the rules |
| recon-whoami.txt | severity | skip | not run |
| recon-whoami.txt | report techniques | skip | not run |
| benign-ip.txt | rules | pass | no rule, as expected |
| benign-ip.txt | retrieval | skip | no required technique |
| benign-ip.txt | context | skip | no required technique |
| benign-ip.txt | severity | skip | not run |
| benign-ip.txt | report techniques | skip | not run |

Retrieval recall 3/7. Context recall 7/7.
Passed 10, failed 3, skipped 12.
