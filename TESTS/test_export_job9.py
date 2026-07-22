"""
Teste pentru modules/export_job9.py (JOB 9 — livrabile finale exportabile).

Verifica in special CORECTIILE aplicate draft-ului original (vezi docstring-ul
modulului): fara afirmatii de conformitate fabricate, fara formate de fisier
false, outline construit din date live.
"""

from modules import export_job9, risk_dashboard


def test_outline_contine_disclaimer_poc():
    """Orice livrabil exportat trebuie sa poarte disclaimerul de POC."""
    outline = export_job9.construieste_outline_prezentare()
    assert "POC" in outline
    assert "ilustrative" in outline.lower() or "sintetice" in outline.lower()


def test_outline_nu_contine_afirmatii_fabricate_din_draft():
    """
    Regula "Nu inventa": draft-ul original hardcoda
    "Toate testele de securitate au fost trecute" si "Status: Finalizat".
    Aceste afirmatii de conformitate NU trebuie sa apara in livrabile.
    """
    outline = export_job9.construieste_outline_prezentare()
    text = outline.lower()
    assert "toate testele de securitate au fost trecute" not in text
    assert "status: finalizat" not in text


def test_outline_declara_ca_testele_nu_sunt_teste_de_securitate():
    """Limitele POC-ului trebuie declarate explicit, nu ascunse."""
    outline = export_job9.construieste_outline_prezentare()
    assert "nu" in outline.lower() and "teste de securitate" in outline.lower()


def test_outline_foloseste_cifre_live_din_feed():
    """
    Outline-ul trebuie sa reflecte numaratoarea REALA din feed-ul curent,
    nu titluri de slide fixe ca in draft-ul original.
    """
    df = risk_dashboard.incarca_dashboard_df()
    sumar = risk_dashboard.sumar_semafor(df)
    outline = export_job9.construieste_outline_prezentare()
    assert f"**{sumar['total']}**" in outline
    assert f"**{sumar['Rosu']}**" in outline
    assert f"**{sumar['unmapped_r155']}**" in outline


def test_outline_nu_inventeaza_cifre_fair_daca_lipseste_simularea():
    """Fara simulare rulata, NU se completeaza cifre FAIR implicite."""
    outline = export_job9.construieste_outline_prezentare(fair_summary=None)
    assert "Nu a fost rulata nicio simulare Open FAIR" in outline


def test_outline_include_cifre_fair_cand_exista_simulare():
    """Cu simulare, cifrele FAIR apar formatate din datele primite."""
    fair_summary = {
        "ale_mediu": 840000.0,
        "ale_p90": 1200000.0,
        "ale_p95": 1500000.0,
    }
    outline = export_job9.construieste_outline_prezentare(
        fair_summary=fair_summary,
        fair_scenario_name="Scenariu test",
    )
    assert "840,000 EUR" in outline
    assert "Scenariu test" in outline


def test_mime_este_markdown_nu_word_sau_powerpoint():
    """
    Regula "Nu minti": exportam Markdown real, nu text simplu etichetat
    drept Word/PowerPoint (care s-ar deschide ca fisier corupt).
    """
    assert export_job9.MIME_MARKDOWN == "text/markdown"
    assert "msword" not in export_job9.MIME_MARKDOWN
    assert "powerpoint" not in export_job9.MIME_MARKDOWN


def test_nota_format_explica_de_ce_nu_doc_ppt():
    """Motivul alegerii formatului trebuie sa fie transparent pentru utilizator."""
    assert ".doc" in export_job9.NOTA_FORMAT
    assert "python-docx" in export_job9.NOTA_FORMAT
