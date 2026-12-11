from soc_assistant.evaluation import (
    CASES,
    EXAMPLES,
    GoldCase,
    case_for_text,
    context_check,
    evaluate_case,
    report_check,
    retrieval_check,
    rule_check,
    to_markdown,
)
from soc_assistant.rag import _fuse, _lexical

SSH = next(case for case in CASES if case.filename == "ssh-bruteforce.log")
BENIGN = next(case for case in CASES if case.filename == "benign-ip.txt")


def test_fusion_ranks_a_technique_found_by_both_searches_first():
    brute = {"id": "T1110.001", "name": "Password Guessing", "document": "password", "distance": None}
    other = {"id": "T9999", "name": "Other", "document": "other", "distance": None}
    fused = _fuse([[other, brute], [brute]], k=1)
    assert fused[0]["id"] == "T1110.001"


def test_word_search_finds_the_technique_that_mentions_the_log_words():
    rows = [
        ("T1110.001", {"name": "Password Guessing"}, "Failed password guessing against an account"),
        ("T9999", {"name": "Other"}, "Unrelated cloud mailbox forwarding rule"),
    ]
    found = {row["id"] for row in _lexical("Failed password for root from 185.220.101.1", rows, k=1)}
    assert found == {"T1110.001"}


def test_example_file_matches_its_expected_grade():
    text = (EXAMPLES / "benign-ip.txt").read_text(encoding="utf-8")
    assert case_for_text(text).filename == "benign-ip.txt"
    assert case_for_text("this alert is not one of the five examples") is None


def test_subtechnique_covers_parent():
    assert retrieval_check({"T1110.001", "T1078"}, SSH).passed is True


def test_retrieval_miss_is_a_fail():
    result = retrieval_check({"T1021.004"}, SSH)
    assert result.passed is False
    assert "T1110" in result.detail
    assert "T1078" in result.detail


def test_benign_retrieval_is_not_scored():
    assert retrieval_check({"T1059.001"}, BENIGN).passed is None


def test_rules_fail_when_a_known_technique_is_absent():
    assert rule_check({"T1110"}, SSH).passed is False


def test_benign_fails_when_a_rule_fires():
    assert rule_check({"T1110"}, BENIGN).passed is False


def test_severity_accepts_either_gold_level():
    assert report_check("High", {"T1110", "T1078"}, SSH)[0].passed is True
    assert report_check("Medium", {"T1110", "T1078"}, SSH)[0].passed is False


def test_case_without_model_skips_the_report():
    case = GoldCase("sample.txt", frozenset({"T1110"}), frozenset({"High"}))
    names = [check.name for check in evaluate_case(case, "failed password", search=None, analyse=None)]
    assert names == ["rules", "retrieval", "severity", "report techniques"]
    assert evaluate_case(case, "failed password", search=None, analyse=None)[1].detail == "not run"


def test_rules_cover_a_technique_the_search_missed():
    result = context_check(set(), {"T1110", "T1078"}, SSH)
    assert result.passed is True
    assert result.detail == "2/2; supplied by the rules"


def test_markdown_marks_pass_fail_and_skip():
    text = to_markdown([(BENIGN, [rule_check(set(), BENIGN), retrieval_check(set(), BENIGN)])], with_llm=False)
    assert "| benign-ip.txt | rules | pass |" in text
    assert "| benign-ip.txt | retrieval | skip |" in text
