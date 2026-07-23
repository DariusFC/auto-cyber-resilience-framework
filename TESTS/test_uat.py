"""
TESTS/test_uat.py

Teste unitare pentru modules/uat.py (Job 8 — partea de UAT propriu-zisa,
lipsa din implementarea initiala care acoperea doar simularea de incident).

Acopera:
- salveaza_feedback_uat scrie corect in CSV, creeaza header daca fisierul nu
  exista, adauga (append) randuri la apeluri succesive;
- calculeaza_sumar_uat calculeaza LIVE din date cunoscute (nu hardcodat);
- validare minima: rating in 1-5, departament dintr-o lista cunoscuta.

Toate testele folosesc `tmp_path` (pytest) pentru izolare — niciun test nu
scrie in `_data/uat_feedback.csv` din repo.
"""

import csv
import os

import pytest

from modules import uat


def _raspunsuri_ok():
    return {item["id"]: "Da" for item in uat.SARCINI_CHECKLIST}


def test_modulul_e_importabil_fara_streamlit_si_nu_creeaza_csv_la_import():
    # Simplul import (deja facut mai sus) nu trebuie sa creeze fisierul CSV
    # implicit in repo.
    assert not os.path.exists(uat.CSV_PATH)


def test_salveaza_feedback_uat_creeaza_fisierul_si_header_ul(tmp_path):
    csv_path = str(tmp_path / "uat_feedback.csv")
    assert not os.path.exists(csv_path)

    uat.salveaza_feedback_uat(
        departament="IT-Dev",
        rating_claritate=4,
        raspunsuri_checklist=_raspunsuri_ok(),
        csv_path=csv_path,
    )

    assert os.path.exists(csv_path)
    with open(csv_path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 1
    assert rows[0]["departament"] == "IT-Dev"
    assert rows[0]["rating_claritate"] == "4"
    assert rows[0][f"checklist_{uat.SARCINI_CHECKLIST[0]['id']}"] == "Da"


def test_salveaza_feedback_uat_adauga_randuri_la_apeluri_succesive(tmp_path):
    csv_path = str(tmp_path / "uat_feedback.csv")

    uat.salveaza_feedback_uat(
        departament="Management",
        rating_claritate=5,
        raspunsuri_checklist=_raspunsuri_ok(),
        csv_path=csv_path,
    )
    uat.salveaza_feedback_uat(
        departament="Financiar",
        rating_claritate=3,
        raspunsuri_checklist=_raspunsuri_ok(),
        csv_path=csv_path,
    )

    with open(csv_path, newline="", encoding="utf-8") as f:
        lines = f.readlines()
    # 1 linie header + 2 randuri de date; header NU trebuie sa se repete.
    assert len(lines) == 3

    rows = uat.incarca_feedback_uat(csv_path)
    assert len(rows) == 2
    assert [r["departament"] for r in rows] == ["Management", "Financiar"]


def test_calculeaza_sumar_uat_fara_date_returneaza_zero(tmp_path):
    csv_path = str(tmp_path / "nu_exista.csv")
    sumar = uat.calculeaza_sumar_uat(csv_path)
    assert sumar["numar_raspunsuri"] == 0
    assert sumar["medie_rating"] is None
    assert sumar["procent_checklist_da"] is None
    assert sumar["distributie_departamente"] == {}


def test_calculeaza_sumar_uat_calculeaza_live_din_date_cunoscute(tmp_path):
    csv_path = str(tmp_path / "uat_feedback.csv")

    raspunsuri_toate_da = _raspunsuri_ok()
    raspunsuri_jumatate_nu = dict(_raspunsuri_ok())
    # Seteaza jumatate din sarcini pe "Nu" pentru un al doilea raspuns.
    ids = [item["id"] for item in uat.SARCINI_CHECKLIST]
    for i in ids[: len(ids) // 2]:
        raspunsuri_jumatate_nu[i] = "Nu"

    uat.salveaza_feedback_uat(
        departament="HR",
        rating_claritate=4,
        raspunsuri_checklist=raspunsuri_toate_da,
        csv_path=csv_path,
    )
    uat.salveaza_feedback_uat(
        departament="HR",
        rating_claritate=2,
        raspunsuri_checklist=raspunsuri_jumatate_nu,
        csv_path=csv_path,
    )

    sumar = uat.calculeaza_sumar_uat(csv_path)
    assert sumar["numar_raspunsuri"] == 2
    assert sumar["medie_rating"] == pytest.approx((4 + 2) / 2)

    total_sarcini = len(uat.SARCINI_CHECKLIST)
    total_intrebari = total_sarcini * 2
    total_da = total_sarcini + (total_sarcini - len(ids) // 2)
    procent_asteptat = 100.0 * total_da / total_intrebari
    assert sumar["procent_checklist_da"] == pytest.approx(procent_asteptat)

    assert sumar["distributie_departamente"] == {"HR": 2}


def test_validare_departament_invalid_ridica_eroare(tmp_path):
    csv_path = str(tmp_path / "uat_feedback.csv")
    with pytest.raises(uat.UatValidationError):
        uat.salveaza_feedback_uat(
            departament="Marketing-Inexistent",
            rating_claritate=3,
            raspunsuri_checklist=_raspunsuri_ok(),
            csv_path=csv_path,
        )
    assert not os.path.exists(csv_path)


@pytest.mark.parametrize("rating_invalid", [0, 6, -1, 10])
def test_validare_rating_in_afara_intervalului_1_5_ridica_eroare(tmp_path, rating_invalid):
    csv_path = str(tmp_path / "uat_feedback.csv")
    with pytest.raises(uat.UatValidationError):
        uat.salveaza_feedback_uat(
            departament="Legal",
            rating_claritate=rating_invalid,
            raspunsuri_checklist=_raspunsuri_ok(),
            csv_path=csv_path,
        )
    assert not os.path.exists(csv_path)


def test_validare_raspuns_checklist_invalid_ridica_eroare(tmp_path):
    csv_path = str(tmp_path / "uat_feedback.csv")
    raspunsuri_gresite = dict(_raspunsuri_ok())
    primul_id = uat.SARCINI_CHECKLIST[0]["id"]
    raspunsuri_gresite[primul_id] = "Poate"

    with pytest.raises(uat.UatValidationError):
        uat.salveaza_feedback_uat(
            departament="Altul",
            rating_claritate=3,
            raspunsuri_checklist=raspunsuri_gresite,
            csv_path=csv_path,
        )
    assert not os.path.exists(csv_path)


def test_departamente_valide_include_lista_ceruta():
    for dep in ["Management", "Financiar", "HR", "IT-Dev", "Legal", "Altul"]:
        assert dep in uat.DEPARTAMENTE_VALIDE


def test_render_uat_section_functie_expusa_pentru_integrare():
    assert hasattr(uat, "render_uat_section")
    assert callable(uat.render_uat_section)
