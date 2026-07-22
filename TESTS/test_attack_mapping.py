"""
TESTS/test_attack_mapping.py

Teste unitare pentru maparea ilustrativa a amenintarilor (modules/attack_mapping.py).

Acopera:
- toate cele 7 categorii R155 au exact o intrare in mapare;
- ID-urile R155 din mapare corespund exact cu cele din modules/r155.py (fara orfane,
  fara duplicate);
- as_table_rows() intoarce 7 randuri, fiecare cu cheile asteptate;
- (sesiunea 9 — JOB 4) validare SEMANTICA: cele 3 perechi CAPEC<->CWE corectate
  au valorile oficiale asteptate, CWE-urile gresite anterior (CWE-200/CWE-306/
  CWE-320) nu mai apar in pozitiile lor, si literalul "Manipulation" (tactica
  ATM inexistenta) nu mai apare nicaieri in tabel.
"""

from dataclasses import replace

from modules import r155
from modules import attack_mapping


CHEI_ASTEPTATE = {
    "ID R155",
    "Categorie R155",
    "CAPEC",
    "CWE",
    "Auto-ISAC ATM (tactica)",
    "ATT&CK for ICS",
    "Statut CAPEC-CWE",
    "Sursa CAPEC-CWE",
    "Nota",
}

# Perechi CAPEC<->CWE "cunoscute oficial" (verificate manual de coordonator
# fata de capec.mitre.org, sesiunea 9 — JOB 4), folosite ca fixture de test
# pentru a confirma ca tabelul reflecta maparile oficiale corecte, nu cele
# gresite folosite anterior.
PERECHI_CAPEC_CWE_OFICIALE = {
    "R155-C4": {
        "capec": "CAPEC-98",
        "cwe_asteptat": "CWE-451",
        "cwe_gresit_anterior": "CWE-200",
    },
    "R155-C5": {
        "capec": "CAPEC-390",
        "cwe_asteptat": attack_mapping.NU_SE_APLICA,
        "cwe_gresit_anterior": "CWE-306",
    },
    "R155-C7": {
        "capec": "CAPEC-97",
        # Oricare dintre cele 5 CWE-uri oficiale CAPEC-97 e acceptabil aici;
        # ceea ce se verifica STRICT este ca CWE-320 (gresit) nu mai apare.
        "cwe_asteptate_valide": {"CWE-327", "CWE-1204", "CWE-1240", "CWE-1241", "CWE-1279"},
        "cwe_gresit_anterior": "CWE-320",
    },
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


# ---------------------------------------------------------------------------
# Validare SEMANTICA (sesiunea 9 — JOB 4): perechile CAPEC<->CWE corectate
# ---------------------------------------------------------------------------


def test_capec98_r155_c4_are_cwe451_nu_cwe200():
    m = attack_mapping.get_mapping_by_id("R155-C4")
    info = PERECHI_CAPEC_CWE_OFICIALE["R155-C4"]
    assert info["capec"] in m.capec
    assert info["cwe_asteptat"] in m.cwe
    assert info["cwe_gresit_anterior"] not in m.cwe


def test_capec390_r155_c5_nu_are_mapare_cwe_oficiala():
    m = attack_mapping.get_mapping_by_id("R155-C5")
    info = PERECHI_CAPEC_CWE_OFICIALE["R155-C5"]
    assert info["capec"] in m.capec
    assert m.cwe == attack_mapping.NU_SE_APLICA
    assert info["cwe_gresit_anterior"] not in m.cwe


def test_capec97_r155_c7_are_un_cwe_din_lista_oficiala_nu_cwe320():
    m = attack_mapping.get_mapping_by_id("R155-C7")
    info = PERECHI_CAPEC_CWE_OFICIALE["R155-C7"]
    assert info["capec"] in m.capec
    assert info["cwe_gresit_anterior"] not in m.cwe
    assert any(cwe in m.cwe for cwe in info["cwe_asteptate_valide"])


def test_cwe_gresite_anterior_nu_mai_apar_nicaieri_in_tabel():
    """CWE-200, CWE-306, CWE-320 nu mai apar deloc in campul `cwe` al tabelului."""
    cwe_gresite = {"CWE-200", "CWE-306", "CWE-320"}
    for m in attack_mapping.ATTACK_MAPPINGS:
        for cwe_gresit in cwe_gresite:
            assert cwe_gresit not in m.cwe


def test_atm_tactic_nu_mai_contine_literalul_manipulation():
    """Tactica ATM 'Manipulation' nu e o denumire oficiala Auto-ISAC ATM."""
    for m in attack_mapping.ATTACK_MAPPINGS:
        assert m.atm_tactic != "Manipulation"
        assert "Manipulation" not in m.atm_tactic


def test_r155_c2_si_c6_au_tactici_atm_reale():
    tactici_oficiale_confirmate = {
        "Manipulate Environment",
        "Initial Access",
        "Execution",
        "Persistence",
        "Privilege Escalation",
        "Defense Evasion",
        "Credential Access",
        "Discovery",
        "Lateral Movement",
        "Collection",
        "Command and Control",
        "Exfiltration",
        "Affect Vehicle Function",
    }
    m_c2 = attack_mapping.get_mapping_by_id("R155-C2")
    m_c6 = attack_mapping.get_mapping_by_id("R155-C6")
    assert m_c2.atm_tactic in tactici_oficiale_confirmate
    assert m_c6.atm_tactic in tactici_oficiale_confirmate
    assert m_c2.atm_tactic == "Manipulate Environment"
    assert m_c6.atm_tactic == "Affect Vehicle Function"


def test_intregul_tabel_trece_validatorul_semantic():
    assert attack_mapping.validate_attack_mappings() == []


def test_relatiile_verified_sunt_restrictionate_prin_allowlist():
    mapping = attack_mapping.get_mapping_by_id("R155-C4")
    invalid = replace(mapping, cwe="CWE-200 (Exposure of Sensitive Information)")
    erori = attack_mapping.validate_attack_mapping_entry(invalid)
    assert any("nu este in allowlist" in eroare for eroare in erori)


def test_relatie_capec_cwe_oficiala_este_acceptata():
    mapping = attack_mapping.get_mapping_by_id("R155-C4")
    assert attack_mapping.validate_attack_mapping_entry(mapping) == []


def test_capec390_este_explicit_unverified_fara_relatie_cwe():
    mapping = attack_mapping.get_mapping_by_id("R155-C5")
    assert mapping.capec_cwe_status == attack_mapping.STATUS_UNVERIFIED
    assert mapping.cwe == attack_mapping.NU_SE_APLICA


def test_statut_semantic_necunoscut_este_respins():
    mapping = attack_mapping.get_mapping_by_id("R155-C1")
    invalid = replace(mapping, capec_cwe_status="UNKNOWN")
    assert any(
        "statut semantic invalid" in eroare
        for eroare in attack_mapping.validate_attack_mapping_entry(invalid)
    )


def test_tactica_atm_nepermisa_este_respinsa():
    mapping = attack_mapping.get_mapping_by_id("R155-C2")
    invalid = replace(mapping, atm_tactic="Manipulation")
    assert any(
        "tactica ATM nepermisa" in eroare
        for eroare in attack_mapping.validate_attack_mapping_entry(invalid)
    )
