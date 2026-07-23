"""
Teste pentru modules/stride_mapper.py.

Accentul cade pe CORECTIILE aplicate draft-ului `aumovio_streamlit_app.py`:
numerotarea oficiala a clauzelor Annex 5, absenta etichetei false "dummy"
pe CVE-uri reale, si comportamentul onest al clasificatorului euristic.
"""

import pytest

from modules import r155, stride_mapper


def test_clauzele_annex5_sunt_in_ordinea_oficiala():
    """
    Draft-ul original avea 4.3.6 folosit pentru TREI lucruri diferite si
    back-end pe 4.3.2 in loc de 4.3.1. Ordinea oficiala este 4.3.1 back-end,
    4.3.2 canale de comunicatie, 4.3.3 update, 4.3.4 actiuni umane,
    4.3.5 conectivitate externa, 4.3.6 date/cod, 4.3.7 protectie insuficienta.
    """
    assert stride_mapper.R155_ANNEX5_CLAUSES == {
        "4.3.1": "R155-C1",
        "4.3.2": "R155-C2",
        "4.3.3": "R155-C3",
        "4.3.4": "R155-C4",
        "4.3.5": "R155-C5",
        "4.3.6": "R155-C6",
        "4.3.7": "R155-C7",
    }


def test_fiecare_clauza_are_eticheta_unica():
    """Nicio eticheta nu trebuie refolosita pentru clauze diferite."""
    etichete = list(stride_mapper.R155_CLAUSE_LABELS.values())
    assert len(etichete) == len(set(etichete))


def test_clauzele_sunt_consistente_cu_taxonomia_validata():
    """Fiecare clauza trebuie sa trimita la o categorie reala din modules/r155.py."""
    ids_valide = {c.id for c in r155.R155_CATEGORIES}
    for clauza in stride_mapper.R155_ANNEX5_CLAUSES:
        categorie = stride_mapper.clauza_to_categorie_r155(clauza)
        assert categorie in ids_valide
        assert stride_mapper.descriere_clauza(clauza)


def test_clauza_necunoscuta_ridica_eroare():
    with pytest.raises(ValueError):
        stride_mapper.clauza_to_categorie_r155("4.3.9")


def test_niciun_cvss_nu_e_prezentat_ca_verificat():
    """
    Regula "Nu inventa": scorurile CVSS din draft nu au fost confirmate la NVD,
    deci niciun CVE nu are voie sa declare un CVSS verificat.
    """
    assert all(not c.cvss_verificat for c in stride_mapper.CVE_REALE)


def test_fiecare_cve_are_status_si_sursa_de_verificare():
    """Trasabilitate: fiecare intrare declara ce a fost verificat si unde."""
    for c in stride_mapper.CVE_REALE:
        assert c.status_verificare in {"VERIFICAT", "NEVERIFICAT"}
        assert c.sursa_verificare


def test_stride_folosit_e_din_vocabularul_oficial():
    """Doar cele 6 categorii STRIDE reale sunt permise."""
    for c in stride_mapper.CVE_REALE:
        for s in c.stride:
            assert s in stride_mapper.STRIDE_CATEGORII


def test_clasificare_uds_merge_pe_canale_de_comunicatie():
    rez = stride_mapper.clasifica_text_amenintare(
        "Remote attacker crashes a UDS server over ISO-TP and DoIP"
    )
    assert rez.clauza_r155 == "4.3.2"
    assert "Denial of Service" in rez.stride


def test_clasificare_ota_merge_pe_update_4_3_3():
    """In draft, update-ul era pus gresit pe 4.3.7; corect este 4.3.3."""
    rez = stride_mapper.clasifica_text_amenintare("Malicious OTA firmware update package")
    assert rez.clauza_r155 == "4.3.3"


def test_text_necunoscut_nu_forteaza_o_categorie_implicita():
    """
    Draft-ul cadea implicit pe "4.3.2 Back-end servers" pentru orice text
    nerecunoscut. Corect: se marcheaza UNMAPPED, ca in modules/osint.py.
    """
    rez = stride_mapper.clasifica_text_amenintare("zzz text fara cuvinte cheie zzz")
    assert rez.categorie_r155 == "UNMAPPED"
    assert rez.incredere == "Nedeterminat"
    assert rez.stride == []


def test_incredere_declarata_ca_euristica_nu_ca_ai():
    """UI-ul si modelul de date nu trebuie sa sugereze inferenta AI."""
    rez = stride_mapper.clasifica_text_amenintare("CAN bus injection")
    assert "euristica" in rez.incredere.lower()
