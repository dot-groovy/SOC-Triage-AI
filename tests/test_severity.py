from soc_assistant.severity import apply_minimum, minimum_severity


def test_no_enrichment_is_informational():
    assert minimum_severity({}) == "Informational"


def test_many_virustotal_detections_is_high():
    assert minimum_severity({"x": {"virustotal": {"malicious": 30}}}) == "High"


def test_high_abuseipdb_score_is_high():
    assert minimum_severity({"1.2.3.4": {"abuseipdb": {"abuse_score": 90}}}) == "High"


def test_weak_signal_is_medium():
    assert minimum_severity({"x": {"virustotal": {"malicious": 1}}}) == "Medium"


def test_api_error_does_not_crash():
    assert minimum_severity({"x": {"virustotal": {"error": "timeout"}}}) == "Informational"


def test_strongest_signal_wins_regardless_of_order():
    enrichment = {"a": {"virustotal": {"malicious": 1}}, "b": {"virustotal": {"malicious": 30}}}
    assert minimum_severity(enrichment) == "High"


def test_rule_hit_raises_minimum():
    assert minimum_severity({}, [{"severity": "Critical"}]) == "Critical"


def test_minimum_raises_severity_but_never_lowers_it():
    assert apply_minimum("Low", "High") == "High"
    assert apply_minimum("Critical", "Medium") == "Critical"
