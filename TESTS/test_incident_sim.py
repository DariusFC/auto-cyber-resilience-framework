"""
TESTS/test_incident_sim.py

Teste unitare pentru modules/incident_sim.py si modules/roadmap.py (Job 8/9).

Acopera:
- modulele sunt importabile fara streamlit instalat/rulat (import lazy);
- valoarea EUR/an afisata la simularea ransomware (T1486) este EXACT cea
  returnata din calculul curent de risk_dashboard.leaga_impact_fair, nu o
  cifra hardcodata separat - regula "Nu inventa";
- tab-ul de roadmap NU afirma ca aplicatia e "100% finalizata".
"""

from modules import incident_sim, risk_dashboard, roadmap
from modules.roadmap import STADIU_ACTUAL_NOTA


def test_modulele_sunt_importabile_si_au_functiile_de_render():
    assert hasattr(incident_sim, "render_incident_sim_tab")
    assert callable(incident_sim.render_incident_sim_tab)
    assert hasattr(roadmap, "render_roadmap_tab")
    assert callable(roadmap.render_roadmap_tab)


def test_valoarea_eur_ransomware_coincide_cu_dashboard_ul_deja_calculat():
    nume_scenariu, expunere_eur = incident_sim.obtine_impact_ransomware()
    nume_dashboard, expunere_dashboard = risk_dashboard.leaga_impact_fair("T1486")

    assert nume_scenariu == nume_dashboard
    assert expunere_eur == expunere_dashboard
    assert expunere_eur is not None and expunere_eur > 0


def test_valoarea_eur_ransomware_nu_e_hardcodata_gresit():
    # Reflecta explicit cerinta: NU trebuie sa fie "2.5M EUR" sau orice alta
    # cifra deconectata de calculul real din risk_dashboard/simple_fair.
    _, expunere_eur = incident_sim.obtine_impact_ransomware()
    assert expunere_eur != 2_500_000.0


def test_roadmap_nu_afirma_ca_aplicatia_e_100_procente_finalizata():
    # Verificam continutul afisat efectiv utilizatorului (textele publice),
    # nu docstring-urile/comentariile interne care DISCUTA despre regula.
    continut_afisat = " ".join(
        [STADIU_ACTUAL_NOTA] + [item["titlu"] + " " + item["descriere"] for item in roadmap.ROADMAP_ITEMS]
    ).lower()
    assert "100% finalizat" not in continut_afisat
    assert "aplicatia este 100%" not in continut_afisat
    # Trebuie sa marcheze explicit continutul drept roadmap/viitor.
    assert "viitoare" in continut_afisat


def test_roadmap_are_cel_putin_patru_directii_descrise():
    assert len(roadmap.ROADMAP_ITEMS) >= 4
    for item in roadmap.ROADMAP_ITEMS:
        assert "titlu" in item and "descriere" in item
