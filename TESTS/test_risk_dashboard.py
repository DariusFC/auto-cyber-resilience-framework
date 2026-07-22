"""
TESTS/test_risk_dashboard.py

Teste unitare pentru dashboard-ul de risc / semafor (modules/risk_dashboard.py),
sesiunea 12 — JOB 6.

Acopera:
- clasificarea semafor pe benzile oficiale CVSS v3.1 (FIRST.org), inclusiv
  cazurile limita exacte la granitele benzilor (8.9 vs 9.0, 3.9 vs 4.0,
  6.9 vs 7.0);
- ca numaratorile de sumar (sumar_semafor) corespund CONTINUTULUI REAL al
  feed-ului curent, calculat direct din date in test (nu hardcodat separat);
- ca 'UNMAPPED' (categorie R155) nu dispare din sumar, ci e raportat explicit;
- ca o alerta fara scenariu FAIR asociat documentat NU primeste o suma EUR
  inventata (ramane None).
"""

import pandas as pd
import pytest

from modules import osint, risk_dashboard


# --- Clasificare semafor: cazuri cunoscute + limite exacte ------------------

@pytest.mark.parametrize(
    "cvss,asteptat",
    [
        (10.0, risk_dashboard.NIVEL_ROSU),
        (9.1, risk_dashboard.NIVEL_ROSU),
        (9.0, risk_dashboard.NIVEL_ROSU),      # limita inferioara Critical
        (8.9, risk_dashboard.NIVEL_ROSU),      # limita superioara High
        (7.0, risk_dashboard.NIVEL_ROSU),      # limita inferioara High
        (6.9, risk_dashboard.NIVEL_GALBEN),    # limita superioara Medium
        (4.0, risk_dashboard.NIVEL_GALBEN),    # limita inferioara Medium
        (3.9, risk_dashboard.NIVEL_VERDE),     # limita superioara Low
        (0.1, risk_dashboard.NIVEL_VERDE),     # limita inferioara Low
        (0.0, risk_dashboard.NIVEL_VERDE),
    ],
)
def test_clasifica_semafor_cvss_benzi(cvss, asteptat):
    assert risk_dashboard.clasifica_semafor_cvss(cvss) == asteptat


def test_clasifica_semafor_respinge_valori_in_afara_intervalului():
    with pytest.raises(ValueError):
        risk_dashboard.clasifica_semafor_cvss(10.1)
    with pytest.raises(ValueError):
        risk_dashboard.clasifica_semafor_cvss(-0.1)


@pytest.mark.parametrize(
    "cvss,asteptat",
    [(9.0, "Critical"), (8.9, "High"), (4.0, "Medium"), (0.1, "Low"), (0.0, "None")],
)
def test_banda_cvss_ramane_distincta_de_semafor(cvss, asteptat):
    assert risk_dashboard.clasifica_severitate_cvss(cvss) == asteptat


# --- Sumar calculat live, comparat cu asteptarea derivata din date ----------

def test_sumar_semafor_corespunde_datelor_reale_ale_feedului_curent():
    df = risk_dashboard.incarca_dashboard_df()

    # Asteptarea NU e hardcodata aici — se recalculeaza direct din feed,
    # aplicand aceeasi regula CVSS, pentru a verifica ca sumar_semafor()
    # nu deviaza de la continutul real al datelor.
    asteptat_rosu = sum(1 for v in df["cvss_score"] if float(v) >= 7.0)
    asteptat_galben = sum(1 for v in df["cvss_score"] if 4.0 <= float(v) < 7.0)
    asteptat_verde = sum(1 for v in df["cvss_score"] if float(v) < 4.0)
    asteptat_unmapped = int((df["categorie_r155"] == osint.SENTINELA_NEMAPAT).sum())

    sumar = risk_dashboard.sumar_semafor(df)

    assert sumar[risk_dashboard.NIVEL_ROSU] == asteptat_rosu
    assert sumar[risk_dashboard.NIVEL_GALBEN] == asteptat_galben
    assert sumar[risk_dashboard.NIVEL_VERDE] == asteptat_verde
    assert sumar["unmapped_r155"] == asteptat_unmapped
    assert sumar["total"] == len(df)
    assert sumar[risk_dashboard.NIVEL_ROSU] + sumar[risk_dashboard.NIVEL_GALBEN] + sumar[risk_dashboard.NIVEL_VERDE] == len(df)


def test_sumar_semafor_pe_date_sintetice_controlate():
    df = pd.DataFrame({
        "cvss_score": [9.5, 7.2, 5.0, 2.0, 6.9],
        "categorie_r155": ["R155-C1", "UNMAPPED", "R155-C2", "UNMAPPED", "R155-C3"],
    })
    df = risk_dashboard.with_semafor(df)
    sumar = risk_dashboard.sumar_semafor(df)
    assert sumar[risk_dashboard.NIVEL_ROSU] == 2
    assert sumar[risk_dashboard.NIVEL_GALBEN] == 2
    assert sumar[risk_dashboard.NIVEL_VERDE] == 1
    assert sumar["unmapped_r155"] == 2
    assert sumar["total"] == 5


# --- UNMAPPED nu dispare -----------------------------------------------------

def test_unmapped_nu_dispare_din_sumar_chiar_daca_zero():
    df = pd.DataFrame({
        "cvss_score": [9.0, 5.0],
        "categorie_r155": ["R155-C1", "R155-C2"],
    })
    df = risk_dashboard.with_semafor(df)
    sumar = risk_dashboard.sumar_semafor(df)
    assert "unmapped_r155" in sumar
    assert sumar["unmapped_r155"] == 0


def test_impact_business_pentru_unmapped_are_text_dedicat():
    text = risk_dashboard.impact_business_r155(osint.SENTINELA_NEMAPAT)
    assert text == risk_dashboard.IMPACT_BUSINESS_UNMAPPED
    assert text  # non-gol


# --- Legatura FAIR: doar unde exista, niciodata inventata -------------------

def test_leaga_impact_fair_technique_cunoscut_returneaza_suma():
    nume_scenariu, expunere = risk_dashboard.leaga_impact_fair("T1486")
    assert nume_scenariu == "Ransomware tip Continental 2022 (ilustrativ)"
    assert expunere is not None
    assert expunere > 0


def test_leaga_impact_fair_technique_necunoscut_nu_inventeaza_suma():
    nume_scenariu, expunere = risk_dashboard.leaga_impact_fair("T1195")
    assert nume_scenariu is None
    assert expunere is None


def test_leaga_impact_fair_technique_none_nu_inventeaza_suma():
    nume_scenariu, expunere = risk_dashboard.leaga_impact_fair(None)
    assert nume_scenariu is None
    assert expunere is None


def test_tabel_alerte_rosii_are_na_pentru_alerte_fara_scenariu_fair():
    df = risk_dashboard.incarca_dashboard_df()
    tabel = risk_dashboard.tabel_alerte_rosii(df)
    assert not tabel.empty

    # Cel putin o alerta rosie fara legatura FAIR documentata (ex. T1195,
    # T1133, T1078, T1530, AML.T0051.*) trebuie sa aiba "N/A", nu o suma.
    fara_legatura = tabel[tabel["Scenariu FAIR legat"] == "N/A (fara legatura documentata)"]
    assert not fara_legatura.empty
    assert (fara_legatura["Impact estimat (EUR/an)"] == "N/A").all()

    # Alertele legate de ransomware (T1486/T1490) trebuie sa aiba o suma reala.
    legate = tabel[tabel["Scenariu FAIR legat"] == "Ransomware tip Continental 2022 (ilustrativ)"]
    assert not legate.empty
    assert (legate["Impact estimat (EUR/an)"] != "N/A").all()


def test_tabel_alerte_rosii_contine_doar_banda_rosie():
    df = risk_dashboard.incarca_dashboard_df()
    tabel = risk_dashboard.tabel_alerte_rosii(df)
    for cvss in tabel["CVSS"]:
        assert float(cvss) >= 7.0
