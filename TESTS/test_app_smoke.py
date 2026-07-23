"""UAT automatizat minimal pentru parcursul Streamlit complet."""

from pathlib import Path

from streamlit.testing.v1 import AppTest


def test_aplicatia_randeaza_toate_taburile_fara_exceptii():
    app_path = Path(__file__).resolve().parents[1] / "app_automotive.py"
    app = AppTest.from_file(str(app_path), default_timeout=20).run()
    assert not app.exception
    etichete = {tab.label for tab in app.tabs}
    assert {
        "Simulare Incidente (JOB 8)",
        "UAT & Feedback (JOB 8)",
        "Livrabile Finale (JOB 9)",
        "Threat Model & Risc",
        "Matrice R155 & STRIDE",
        "ML-IDS (Isolation Forest)",
        "Detectie Malware (ML)",
    } <= etichete

    # UAT este randat o singura data si nu este inclus in JOB 9.
    uat_headers = [
        element.value
        for element in app.subheader
        if "Testare de acceptanta (UAT)" in element.value
    ]
    assert len(uat_headers) == 1
