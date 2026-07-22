"""
TESTS/test_attack_mapping.py

Teste unitare pentru maparea ilustrativa a amenintarilor (modules/attack_mapping.py).

Acopera:
- toate cele 7 categorii R155 au exact o intrare in mapare;
- ID-urile R155 din mapare corespund exact cu cele din modules/r155.py (fara orfane,
  fara duplicate);
- as_table_rows() intoarce 7 randuri, fiecare cu cheile asteptate.
"""

from modules import r155
from modules import attack_mapping


CHEI_ASTEPTATE = {
    "ID R155",
    "Categorie R155",
    "CAPEC",
    "CWE",
    "Auto-ISAC ATM (tactica)",
    "ATT&CK for ICS",
    "Nota",
}


def test_exista_o_intrare_pentru_fiecare_categorie_r155():
    id_r155_din_mapare = {m.id_r155 for m in attack_mapping.ATTACK_MAPPINGS}
    id_r155_oficiale = {c.id for c in r155.R155_CATEGORIES}
    # Fiecare categorie R155 este acoperita, fara ID-uri orfane in mapare.
    assert id_r155_din_mapare == id_r155_oficiale


def test_nu_exista_duplicate_de_id_r155():
    ids = [m.id_r155 for m in attack_mapping.ATTACK_MAPPINGS]
    assert len(ids) == len(set(ids))
    assert len(ids) == 7


def test_as_table_rows_intoarce_7_randuri_cu_cheile_asteptate():
    randuri = attack_mapping.as_table_rows()
    assert len(randuri) == 7
    for rand in randuri:
        assert set(rand.keys()) == CHEI_ASTEPTATE


def test_categoriile_din_tabel_corespund_numelor_r155():
    for rand in attack_mapping.as_table_rows():
        cat = r155.get_category_by_id(rand["ID R155"])
        assert rand["Categorie R155"] == cat.nume


def test_get_mapping_by_id_ridica_eroare_pe_id_necunoscut():
    import pytest

    with pytest.raises(ValueError):
        attack_mapping.get_mapping_by_id("R155-C99")
