"""Teste semantice pentru threat model-ul SQL / AI / post-quantum."""

from dataclasses import replace

from modules import threat_model


def test_scenariile_implicite_sunt_valide_semantic():
    assert threat_model.valideaza_scenarii() == []


def test_sql_injection_foloseste_relatiile_oficiale():
    sql = next(s for s in threat_model.SCENARII if s.id_scenariu == "TM-SQL-01")
    assert sql.id_uri_taxonomice == ("CAPEC-66", "CWE-89")
    assert sql.statut_dovezi == threat_model.STATUS_VERIFIED
    assert sql.statut_mapare_r155 == threat_model.STATUS_INFERRED


def test_prompt_injection_direct_si_indirect_folosesc_subtehnicile_distincte():
    direct = next(s for s in threat_model.SCENARII if s.id_scenariu == "TM-AI-01")
    indirect = next(s for s in threat_model.SCENARII if s.id_scenariu == "TM-AI-02")
    assert direct.id_uri_taxonomice == ("AML.T0051.000",)
    assert indirect.id_uri_taxonomice == ("AML.T0051.001",)
    assert direct.categorie_r155 == "UNMAPPED"
    assert indirect.categorie_r155 == "UNMAPPED"


def test_lantul_sql_ai_este_marcat_inferred_nu_verified():
    lant = next(s for s in threat_model.SCENARII if s.id_scenariu == "TM-CHAIN-01")
    assert lant.statut_dovezi == threat_model.STATUS_INFERRED
    assert "CAPEC-66" in lant.id_uri_taxonomice
    assert "AML.T0051.001" in lant.id_uri_taxonomice


def test_quantum_nu_primeste_id_mitre_sau_r155_inventat():
    quantum = next(s for s in threat_model.SCENARII if s.id_scenariu == "TM-PQC-01")
    assert quantum.id_uri_taxonomice == ()
    assert quantum.categorie_r155 == "UNMAPPED"
    assert quantum.statut_mapare_r155 == "UNMAPPED"
    assert "incert" in quantum.descriere.lower()


def test_validatorul_respinge_id_taxonomic_neaprobat():
    baza = threat_model.SCENARII[0]
    invalid = replace(baza, id_uri_taxonomice=("T9999",))
    erori = threat_model.valideaza_scenarii((invalid,))
    assert any("neverificat" in eroare for eroare in erori)


def test_validatorul_respinge_force_fit_unmapped():
    baza = threat_model.SCENARII[1]
    invalid = replace(baza, statut_mapare_r155=threat_model.STATUS_VERIFIED)
    erori = threat_model.valideaza_scenarii((invalid,))
    assert any("UNMAPPED" in eroare for eroare in erori)


def test_raportul_declara_limitele_si_nu_afirma_vulnerabilitate_aumovio():
    raport = threat_model.genereaza_raport_markdown()
    assert "nu demonstreaza ca Aumovio este vulnerabila" in raport
    assert "nu constituie test de penetrare" in raport
    assert "Aumovio este vulnerabila la SQL injection" not in raport
    assert "computer cuantic disponibil" not in raport


def test_randurile_tabelului_sunt_derivate_din_scenarii():
    randuri = threat_model.randuri_tabel()
    assert len(randuri) == len(threat_model.SCENARII)
    assert {r["ID"] for r in randuri} == {s.id_scenariu for s in threat_model.SCENARII}
