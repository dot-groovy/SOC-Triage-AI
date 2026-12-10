from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def test_loading_an_example_shows_rule_hits():
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.selectbox(key="example").select("powershell-suspicious.txt").run()
    assert not at.exception
    assert "powershell" in at.text_area(key="input").value
    assert at.metric[1].value == "3"
