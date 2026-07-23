"""
TESTS/test_incident_sim.py

Teste unitare pentru modules/incident_sim.py (JOB 8).

Acopera:
- modulele sunt importabile fara streamlit instalat/rulat (import lazy);
- valoarea EUR/an afisata la simularea ransomware (T1486) este EXACT cea
  returnata din calculul curent de risk_dashboard.leaga_impact_fair, nu o
  cifra hardcodata separat - regula "Nu inventa";
"""

from modules import incident_sim, risk_dashboard


def test_modulele_sunt_importabile_si_au_functiile_de_render():
    assert hasattr(incident_sim, "render_incident_sim_tab")
    assert callable(incident_sim.render_incident_sim_tab)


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
