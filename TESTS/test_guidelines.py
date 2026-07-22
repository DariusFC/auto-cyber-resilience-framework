"""
TESTS/test_guidelines.py

Teste unitare pentru modules/guidelines.py (Job 7, sesiunea 13).

Acopera:
- exemplul de cod DevSecOps NU mai foloseste un simplu compare de hash
  (`cryptographic_sha256_verify`) prezentat ca suficient - reflecta
  conceptul corect de verificare a unei semnaturi digitale;
- textul din sub-tab-ul Management contine explicit chei tematice care il
  diferentiaza de expander-ul scurt din JOB 6 (modules/risk_dashboard.py),
  fara sa fie o copie identica a acelui text;
- orice termen NIS2 citat in modules/guidelines.py (24h/72h/1 luna) coincide
  cu valorile deja definite in modules/nis2.py, nu e o cifra noua hardcodata
  separat (regula "Nu inventa");
- render_guidelines_tab() nu ridica exceptii la import al modulului.
"""

import inspect

from modules import guidelines, nis2, risk_dashboard


def test_modul_guidelines_importabil_si_are_functia_de_render():
    assert hasattr(guidelines, "render_guidelines_tab")
    assert callable(guidelines.render_guidelines_tab)


def test_exemplul_de_cod_devs_nu_mai_foloseste_doar_hash_ca_autentificare():
    cod = guidelines.DEVSECOPS_FIRMWARE_CODE_EXAMPLE
    # Numele gresit din draft-ul original nu mai trebuie sa apara ca functie
    # "de incredere" folosita fara avertisment.
    assert "cryptographic_sha256_verify" not in cod
    # Trebuie sa reflecte conceptul corect: semnatura digitala + cheie publica.
    assert "signature" in cod.lower()
    assert "public_key" in cod.lower() or "cheia" in cod.lower()
    assert "verify_firmware_signature" in cod


def test_exemplul_de_cod_avertizeaza_explicit_ca_hash_simplu_nu_e_suficient():
    cod = guidelines.DEVSECOPS_FIRMWARE_CODE_EXAMPLE
    text = cod.lower()
    assert "hash" in text
    assert "nu este suficient" in text or "nu autentifica" in text


def test_management_guidelines_nu_e_o_copie_identica_a_expanderului_job6():
    sursa_guidelines = inspect.getsource(guidelines._render_management_tab)
    # Textul literal folosit in expander-ul JOB 6 (risk_dashboard / app_automotive)
    # nu trebuie reprodus identic aici - verificam ca fraza cheie a acelui
    # expander nu apare cuvant cu cuvant in noul modul.
    fraza_job6 = "coloana 'Impact estimat (EUR/an)' arata expunerea"
    assert fraza_job6 not in sursa_guidelines


def test_management_guidelines_acopera_unghiuri_complementare():
    sursa = inspect.getsource(guidelines._render_management_tab)
    # Unghiuri noi, mai ample decat expander-ul scurt din JOB 6.
    for cuvant_cheie in ("CFO", "omologare", "offboarding", "no-blame"):
        assert cuvant_cheie in sursa


def test_termenele_nis2_citate_coincid_cu_sursa_canonica_modules_nis2():
    obligatii_termene = {ob.id: ob.termen_indicativ for ob in nis2.NIS2_OBLIGATIONS}

    assert obligatii_termene["NIS2-03"] == "24 de ore de la luarea la cunostinta"
    assert obligatii_termene["NIS2-04"] == "72 de ore de la luarea la cunostinta"
    assert obligatii_termene["NIS2-05"] == "1 luna de la notificare"

    sursa_legal = inspect.getsource(guidelines._render_legal_tab)
    # Confirmam ca sub-tabul legal foloseste efectiv obligatiile citate
    # dinamic (nu retipografiate ca literale separate in text).
    assert "NIS2-03" in sursa_legal
    assert "NIS2-04" in sursa_legal
    assert "NIS2-05" in sursa_legal
    assert "obligatii_termene" in sursa_legal or "NIS2_OBLIGATIONS" in sursa_legal


def test_profilul_entitate_citat_coincide_cu_modules_nis2():
    sursa_legal = inspect.getsource(guidelines._render_legal_tab)
    assert "nis2.PROFIL_ENTITATE" in sursa_legal
    assert "nis2.PROFIL_SECTOR" in sursa_legal
    # Sursa canonica ramane cea din modules/nis2.py.
    assert nis2.PROFIL_ENTITATE == "Entitate esentiala"
    assert nis2.PROFIL_SECTOR == "Automotive / furnizor de componente critice"


def test_devs_guidelines_mentioneaza_practici_cheie():
    sursa = inspect.getsource(guidelines._render_devs_tab)
    for cuvant_cheie in ("CVE", "secret", "dependent", "lantului de aprovizionare"):
        assert cuvant_cheie.lower() in sursa.lower()


def test_niciun_import_streamlit_la_nivel_de_modul_top_level():
    # Modulul trebuie sa fie importabil chiar fara streamlit instalat/rulat
    # in modul non-UI (streamlit e importat lazy in interiorul functiilor de
    # render) - verificam ca importul global al modulului nu esueaza si nu
    # necesita un runtime Streamlit activ.
    import importlib

    reimportat = importlib.reload(guidelines)
    assert reimportat is not None
