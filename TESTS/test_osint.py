"""
TESTS/test_osint.py

Teste unitare pentru ingestia OSINT (modules/osint.py).

Acopera:
- generarea fisierului local de feed daca nu exista (seed ilustrativ);
- validarea coloanelor obligatorii (eroare clara daca lipseste o coloana);
- maparea corecta threat_category -> categorie R155;
- sentinela UNMAPPED (nu mai un fallback fortat pe R155-C7) pentru o
  categorie necunoscuta;
- prezenta si validitatea campurilor noi (technique_id/tactic/attack_domain/
  mitigations/confidence);
- validarea extinsa: interval CVSS, cve_id duplicate, format technique_id;
- (sesiunea 9 — JOB 4) enforcement allowlist: un technique_id cu format valid
  dar neaprobat (ex. "T9999") e respins de validare, nu doar formatul regex;
- (sesiunea 9 — JOB 4) CVE-2026-AUMO-010 foloseste subtehnica AML.T0051.000
  (Direct), nu parintele generic AML.T0051;
- (sesiunea 9 — JOB 4, NOU) campul optional embedded_technique_id (MITRE
  EMB3D) si validarea lui (format TID-### + allowlist EMB3D_TID_VERIFICATE).
"""

import os

import pandas as pd
import pytest

from modules import osint


def test_ingest_genereaza_fisier_daca_nu_exista(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    assert not os.path.exists(file_path)

    df = osint.ingest_osint_feed(file_path=file_path)

    assert os.path.exists(file_path)
    assert not df.empty
    for col in osint.COLOANE_OBLIGATORII:
        assert col in df.columns


def test_ingest_citeste_fisier_existent_fara_suprascriere(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df1 = osint.ingest_osint_feed(file_path=file_path)
    mtime_dupa_prima_ingestie = os.path.getmtime(file_path)

    df2 = osint.ingest_osint_feed(file_path=file_path)
    mtime_dupa_a_doua_ingestie = os.path.getmtime(file_path)

    assert mtime_dupa_prima_ingestie == mtime_dupa_a_doua_ingestie
    pd.testing.assert_frame_equal(df1, df2)


def test_sursele_seed_sunt_marcate_ca_sintetice(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)

    assert (df["source"] == osint.SURSA_SINTETICA).all()
    for sursa_interzisa in ("CSI_Linux_Intelligence", "OSINT_NVD_Feed"):
        assert not (df["source"] == sursa_interzisa).any()


def test_validate_osint_structure_detecteaza_coloana_lipsa():
    df = pd.DataFrame({"cve_id": ["X"], "component": ["Y"]})  # lipsesc threat_category, cvss_score
    erori = osint.validate_osint_structure(df)
    assert any("threat_category" in e for e in erori)
    assert any("cvss_score" in e for e in erori)


def test_validate_osint_structure_fara_erori_pe_seed_valid(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    assert osint.validate_osint_structure(df) == []


def test_ingest_ridica_eroare_pentru_fisier_invalid(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    with open(file_path, "w", encoding="utf-8") as f:
        f.write('[{"cve_id": "X", "component": "Y"}]')  # lipsesc coloane obligatorii

    with pytest.raises(ValueError, match="Feed-ul OSINT"):
        osint.ingest_osint_feed(file_path=file_path)


@pytest.mark.parametrize(
    "threat_category,categorie_asteptata",
    [
        ("Backend Servers", "R155-C1"),
        ("Vehicle Communication Channels", "R155-C2"),
        ("Updates", "R155-C3"),
        ("Unintended Human Actions", "R155-C4"),
        ("External Connectivity", "R155-C5"),
        ("Data/Software Manipulation", "R155-C6"),
        ("Insufficient Security Controls", "R155-C7"),
    ],
)
def test_map_threat_category_to_r155_mapare_directa(threat_category, categorie_asteptata):
    assert osint.map_threat_category_to_r155(threat_category) == categorie_asteptata
    assert osint.is_mapped_directly(threat_category) is True


def test_map_threat_category_to_r155_unmapped_pe_categorie_necunoscuta():
    """O categorie necunoscuta NU mai cade pe R155-C7 — sentinela UNMAPPED explicita."""
    assert osint.map_threat_category_to_r155("Categorie Inexistenta") == "UNMAPPED"
    assert osint.map_threat_category_to_r155("Categorie Inexistenta") != "R155-C7"
    assert osint.is_mapped_directly("Categorie Inexistenta") is False


def test_with_r155_mapping_adauga_coloanele_asteptate(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    df_mapat = osint.with_r155_mapping(df)

    assert "categorie_r155" in df_mapat.columns
    assert "mapare_directa" in df_mapat.columns
    # Categoriile "AI Agent Over-Privileged Access" din seed nu au mapare
    # directa -> nu mai e adevarat ca TOATE inregistrarile sunt mapate direct.
    assert not df_mapat["mapare_directa"].all()
    valori_valide = {f"R155-C{i}" for i in range(1, 8)} | {"UNMAPPED"}
    assert set(df_mapat["categorie_r155"]) <= valori_valide


def test_with_r155_mapping_marcheaza_unmapped_pentru_categorii_ai():
    df = pd.DataFrame(
        {
            "cve_id": ["CVE-X"],
            "component": ["MCP-Server-On-Premise"],
            "threat_category": ["AI Agent Over-Privileged Access"],
            "cvss_score": [7.9],
        }
    )
    df_mapat = osint.with_r155_mapping(df)
    assert df_mapat.loc[0, "categorie_r155"] == "UNMAPPED"
    assert bool(df_mapat.loc[0, "mapare_directa"]) is False


# ---------------------------------------------------------------------------
# Campuri noi (technique_id/tactic/attack_domain/mitigations/confidence)
# ---------------------------------------------------------------------------

CAMPURI_NOI = ["technique_id", "tactic", "attack_domain", "mitigations", "confidence"]


def test_seed_are_campurile_noi_pe_toate_inregistrarile(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    for camp in CAMPURI_NOI:
        assert camp in df.columns


def test_seed_confidence_are_valori_calitative_valide(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    assert set(df["confidence"].dropna()) <= {"Ridicat", "Mediu", "Scazut"}


def test_seed_technique_id_doar_din_lista_verificata(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    id_uri_folosite = set(df["technique_id"].dropna())
    assert id_uri_folosite <= set(osint.MITRE_TECHNIQUES_VERIFICATE.keys())


def test_seed_attack_domain_doar_enterprise_sau_atlas(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    domenii = set(df["attack_domain"].dropna())
    assert domenii <= {"enterprise", "atlas"}


# ---------------------------------------------------------------------------
# validate_osint_feed_rules — CVSS in interval
# ---------------------------------------------------------------------------


def test_valideaza_cvss_in_interval_fara_erori():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [7.5]})
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_cvss_peste_10_da_eroare():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [10.5]})
    erori = osint.validate_osint_feed_rules(df)
    assert any("cvss_score" in e and "A" in e for e in erori)


def test_valideaza_cvss_negativ_da_eroare():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [-1.0]})
    erori = osint.validate_osint_feed_rules(df)
    assert any("cvss_score" in e for e in erori)


def test_valideaza_cvss_nenumeric_da_eroare():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": ["ridicat"]})
    erori = osint.validate_osint_feed_rules(df)
    assert any("nenumeric" in e for e in erori)


def test_valideaza_cvss_limite_inclusive_valide():
    df = pd.DataFrame({"cve_id": ["A", "B"], "cvss_score": [0.0, 10.0]})
    assert osint.validate_osint_feed_rules(df) == []


# ---------------------------------------------------------------------------
# validate_osint_feed_rules — cve_id duplicate
# ---------------------------------------------------------------------------


def test_valideaza_detecteaza_cve_id_duplicat():
    df = pd.DataFrame(
        {
            "cve_id": ["CVE-2026-AUMO-001", "CVE-2026-AUMO-001"],
            "cvss_score": [5.0, 6.0],
        }
    )
    erori = osint.validate_osint_feed_rules(df)
    assert any("duplicate" in e and "CVE-2026-AUMO-001" in e for e in erori)


def test_valideaza_fara_erori_duplicate_pe_seed_original(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    erori = osint.validate_osint_feed_rules(df)
    assert not any("duplicate" in e for e in erori)


# ---------------------------------------------------------------------------
# validate_osint_feed_rules — format technique_id
# ---------------------------------------------------------------------------


def test_valideaza_format_technique_id_attack_valid():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["T1190"]})
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_format_technique_id_attack_subtehnica_valid():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["AML.T0051.001"]})
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_subtehnica_atlas_directa_validata_prin_allowlist():
    df = pd.DataFrame(
        {"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["AML.T0051.000"]}
    )
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_format_technique_id_atlas_valid():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["AML.T0051"]})
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_format_technique_id_null_e_acceptat():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": [None]})
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_format_technique_id_invalid_da_eroare():
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["INVENTAT-123"]})
    erori = osint.validate_osint_feed_rules(df)
    assert any("technique_id" in e and "A" in e for e in erori)


def test_seed_original_trece_validarea_extinsa(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    assert osint.validate_osint_feed_rules(df) == []


# ---------------------------------------------------------------------------
# Enforcement allowlist technique_id (sesiunea 9 — JOB 4)
# ---------------------------------------------------------------------------


def test_valideaza_technique_id_format_valid_dar_neaprobat_da_eroare():
    """'T9999' respecta formatul ATT&CK dar NU e o cheie in
    MITRE_TECHNIQUES_VERIFICATE — trebuie respins ca eroare de validare."""
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["T9999"]})
    erori = osint.validate_osint_feed_rules(df)
    assert any(
        "technique_id" in e and "neverificat" in e and "T9999" in e and "A" in e
        for e in erori
    )


def test_valideaza_technique_id_neaprobat_atlas_da_eroare():
    """Format ATLAS valid dar ID neaprobat (nu e in MITRE_TECHNIQUES_VERIFICATE)."""
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["AML.T9999"]})
    erori = osint.validate_osint_feed_rules(df)
    assert any("technique_id" in e and "neverificat" in e for e in erori)


def test_valideaza_technique_id_aprobat_nu_da_eroare_de_allowlist():
    """Un technique_id valid SI aprobat nu genereaza nicio eroare."""
    df = pd.DataFrame({"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["T1190"]})
    assert osint.validate_osint_feed_rules(df) == []


# ---------------------------------------------------------------------------
# CVE-2026-AUMO-010 -> AML.T0051.000 (Direct), nu AML.T0051 (sesiunea 9 — JOB 4)
# ---------------------------------------------------------------------------


def test_cve_010_foloseste_subtehnica_direct_aml_t0051_000(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    rand = df[df["cve_id"] == "CVE-2026-AUMO-010"].iloc[0]
    assert rand["technique_id"] == "AML.T0051.000"


def test_cve_011_ramane_subtehnica_indirect_aml_t0051_001(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    rand = df[df["cve_id"] == "CVE-2026-AUMO-011"].iloc[0]
    assert rand["technique_id"] == "AML.T0051.001"


def test_aml_t0051_000_e_in_lista_verificata():
    assert "AML.T0051.000" in osint.MITRE_TECHNIQUES_VERIFICATE


# ---------------------------------------------------------------------------
# MITRE EMB3D — campul optional embedded_technique_id (sesiunea 9 — JOB 4, NOU)
# ---------------------------------------------------------------------------


def test_seed_embedded_technique_id_prezent_pe_inregistrari_relevante(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    assert "embedded_technique_id" in df.columns

    mapare_asteptata = {
        "CVE-2026-AUMO-002": "TID-211",
        "CVE-2026-AUMO-003": "TID-407",
        "CVE-2026-AUMO-004": "TID-311",
    }
    for cve_id, tid_asteptat in mapare_asteptata.items():
        rand = df[df["cve_id"] == cve_id].iloc[0]
        assert rand["embedded_technique_id"] == tid_asteptat


def test_seed_embedded_technique_id_doar_din_lista_verificata(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    id_uri_folosite = set(df["embedded_technique_id"].dropna())
    assert id_uri_folosite <= set(osint.EMB3D_TID_VERIFICATE.keys())
    assert len(id_uri_folosite) > 0


def test_valideaza_format_embedded_technique_id_valid():
    df = pd.DataFrame(
        {"cve_id": ["A"], "cvss_score": [5.0], "embedded_technique_id": ["TID-211"]}
    )
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_format_embedded_technique_id_null_e_acceptat():
    df = pd.DataFrame(
        {"cve_id": ["A"], "cvss_score": [5.0], "embedded_technique_id": [None]}
    )
    assert osint.validate_osint_feed_rules(df) == []


def test_valideaza_format_embedded_technique_id_invalid_da_eroare():
    df = pd.DataFrame(
        {"cve_id": ["A"], "cvss_score": [5.0], "embedded_technique_id": ["INVENTAT-999"]}
    )
    erori = osint.validate_osint_feed_rules(df)
    assert any("embedded_technique_id" in e and "A" in e for e in erori)


def test_valideaza_format_embedded_technique_id_valid_dar_neaprobat_da_eroare():
    """'TID-999' respecta formatul EMB3D dar nu e in EMB3D_TID_VERIFICATE."""
    df = pd.DataFrame(
        {"cve_id": ["A"], "cvss_score": [5.0], "embedded_technique_id": ["TID-999"]}
    )
    erori = osint.validate_osint_feed_rules(df)
    assert any(
        "embedded_technique_id" in e and "neverificat" in e and "TID-999" in e
        for e in erori
    )


def test_seed_original_trece_validarea_extinsa_cu_embedded_technique_id(tmp_path):
    """Re-confirmare (dupa adaugarea campului EMB3D) ca seed-ul original ramane valid."""
    file_path = os.path.join(tmp_path, "osint_feed.json")
    df = osint.ingest_osint_feed(file_path=file_path)
    assert osint.validate_osint_feed_rules(df) == []


def test_cve_001_componenta_este_backend_nu_ecu(tmp_path):
    df = osint.ingest_osint_feed(file_path=os.path.join(tmp_path, "osint_feed.json"))
    rand = df[df["cve_id"] == "CVE-2026-AUMO-001"].iloc[0]
    assert rand["component"] == "Telematics-Backend-Server"
    assert rand["threat_category"] == "Backend Servers"
    assert rand["technique_id"] == "T1190"


def test_tactica_relevanta_din_lista_multipla_este_acceptata():
    df = pd.DataFrame({
        "cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["T1078"],
        "tactic": ["Initial Access"], "attack_domain": ["enterprise"],
    })
    assert osint.validate_osint_feed_rules(df) == []


def test_t1078_foloseste_vocabularul_mitre_curent_stealth():
    baza = {"cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["T1078"]}
    stealth = pd.DataFrame({**baza, "tactic": ["Stealth"]})
    vechi = pd.DataFrame({**baza, "tactic": ["Defense Evasion"]})
    assert osint.validate_osint_feed_rules(stealth) == []
    assert any("tactic incoerent" in e for e in osint.validate_osint_feed_rules(vechi))


def test_tactica_si_domeniul_incoerente_sunt_respinse():
    df = pd.DataFrame({
        "cve_id": ["A"], "cvss_score": [5.0], "technique_id": ["T1190"],
        "tactic": ["Impact"], "attack_domain": ["atlas"],
    })
    erori = osint.validate_osint_feed_rules(df)
    assert any("tactic incoerent" in e for e in erori)
    assert any("attack_domain incoerent" in e for e in erori)


def test_ingest_respinge_id_mitre_neaprobat(tmp_path):
    file_path = os.path.join(tmp_path, "osint_feed.json")
    file_path_obj = tmp_path / "osint_feed.json"
    file_path_obj.write_text(
        '[{"cve_id":"X","component":"Y","threat_category":"Updates",'
        '"cvss_score":5.0,"technique_id":"T9999"}]',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="T9999"):
        osint.ingest_osint_feed(file_path=file_path)
