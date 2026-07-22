"""UAT automatizat minimal pentru parcursul Streamlit complet."""

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_aplicatia_randeaza_toate_taburile_fara_exceptii():
    app_path = Path(__file__).resolve().parents[1] / "app_automotive.py"
    app = AppTest.from_file(str(app_path), default_timeout=20).run()
    assert not app.exception
    # 16 tab-uri principale (inclusiv "Livrabile Finale (Export)", JOB 9)
    # + 3 sub-tab-uri in Ghiduri.
    assert len(app.tabs) == 19
