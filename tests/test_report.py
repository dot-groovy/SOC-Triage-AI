import pytest
from pydantic import ValidationError

from soc_assistant.models import MitreTechnique, Report
from soc_assistant.report import technique_url, to_markdown


def _report() -> Report:
    return Report(
        summary="SSH brute force followed by a successful login.",
        severity="High",
        confidence="Medium",
        malicious_iocs=["185.220.101.1"],
        mitre_techniques=[MitreTechnique(id="T1110", name="Brute Force", justification="Many failed passwords.")],
        recommended_steps=["Block the IP", "Reset the admin account password"],
        possible_false_positives=[],
    )


def test_markdown_has_main_sections():
    md = to_markdown(_report(), {"185.220.101.1": {"type": "ipv4", "abuseipdb": {"abuse_score": 100}}})
    assert "severity: High" in md
    assert "[T1110](https://attack.mitre.org/techniques/T1110/) Brute Force" in md
    assert "1. Block the IP" in md
    assert "AbuseIPDB: 100" in md
    assert "`185.220.101.1` (ipv4) **(malicious)**" in md


def test_markdown_without_iocs():
    md = to_markdown(_report(), {})
    assert "No public IOCs found" in md
    assert "No rule matched" in md


def test_sub_technique_url():
    assert technique_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"


def test_invalid_severity_is_rejected():
    data = _report().model_dump() | {"severity": "Severe"}
    with pytest.raises(ValidationError):
        Report.model_validate(data)
