"""
TESTS/test_assets.py

Teste unitare pentru inventarul de active (modules/assets.py).

Acopera:
- summarize pe un DataFrame gol => total_active == 0;
- validate_inventory: detecteaza coloana obligatorie lipsa, valori de
  criticitate invalide si valori goale/NaN in coloanele obligatorii 'nume'/'tip';
- validate_inventory: inventarul implicit valid nu produce erori.
"""

import numpy as np
import pandas as pd

from modules import assets


def test_summarize_dataframe_gol():
    df = pd.DataFrame(columns=assets.COLOANE)
    rezumat = assets.summarize(df)
    assert rezumat["total_active"] == 0
    assert rezumat["pe_criticitate"] == {}
    assert rezumat["pe_tip"] == {}


def test_inventar_implicit_este_valid():
    df = assets.default_inventory()
    assert assets.validate_inventory(df) == []


def test_validate_detecteaza_coloana_lipsa():
    df = pd.DataFrame({"nume": ["A"], "tip": ["X"]})  # lipseste 'criticitate'
    erori = assets.validate_inventory(df)
    assert any("criticitate" in e for e in erori)


def test_validate_detecteaza_criticitate_invalida():
    df = pd.DataFrame(
        {
            "nume": ["A", "B"],
            "tip": ["X", "Y"],
            "criticitate": ["Critic", "FoarteInalt"],  # a doua valoare invalida
        }
    )
    erori = assets.validate_inventory(df)
    assert any("criticitate" in e.lower() for e in erori)
    assert any("FoarteInalt" in e for e in erori)


def test_validate_detecteaza_nume_gol_sau_nan():
    df = pd.DataFrame(
        {
            "nume": ["A", "", np.nan],
            "tip": ["X", "Y", "Z"],
            "criticitate": ["Critic", "Mediu", "Scazut"],
        }
    )
    erori = assets.validate_inventory(df)
    assert any("'nume'" in e for e in erori)


def test_validate_detecteaza_tip_gol():
    df = pd.DataFrame(
        {
            "nume": ["A", "B"],
            "tip": ["X", "   "],  # spatii => tratat ca gol dupa strip
            "criticitate": ["Critic", "Mediu"],
        }
    )
    erori = assets.validate_inventory(df)
    assert any("'tip'" in e for e in erori)


def test_validate_nu_semnaleaza_eroare_pe_input_valid():
    df = pd.DataFrame(
        {
            "nume": ["Activ 1", "Activ 2"],
            "tip": ["Server", "Baza de date"],
            "criticitate": ["Critic", "Ridicat"],
        }
    )
    assert assets.validate_inventory(df) == []


def test_validate_detecteaza_criticitate_nan_fara_typeerror():
    df = pd.DataFrame({"nume": ["A"], "tip": ["X"], "criticitate": [np.nan]})
    erori = assets.validate_inventory(df)
    assert any("'criticitate'" in e for e in erori)


def test_validate_raporteaza_randuri_cu_index_textual():
    df = pd.DataFrame(
        {"nume": [""], "tip": ["X"], "criticitate": ["Critic"]},
        index=["rand-personalizat"],
    )
    erori = assets.validate_inventory(df)
    assert any("randurile: [1]" in e for e in erori)
