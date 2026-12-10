from pathlib import Path

from soc_assistant.detections import detect

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _techniques(name: str) -> set[str]:
    return {d["technique"] for d in detect((EXAMPLES / name).read_text(encoding="utf-8"))}


def test_powershell_example():
    assert {"T1059.001", "T1204.002", "T1105"} <= _techniques("powershell-suspicious.txt")


def test_ssh_bruteforce_with_success():
    assert {"T1110", "T1078"} <= _techniques("ssh-bruteforce.log")


def test_windows_failed_logons():
    assert "T1110" in _techniques("windows-failed-logon.txt")


def test_discovery_burst():
    assert "T1087" in _techniques("recon-whoami.txt")


def test_benign_input_has_no_hits():
    assert _techniques("benign-ip.txt") == set()


def test_single_whoami_is_not_a_burst():
    assert detect("CommandLine: whoami") == []


def test_command_line_word_is_not_cmd():
    assert detect("WINWORD.EXE opened report.docx, CommandLine: none") == []
