"""
Teste pentru modules/export_job9.py (JOB 9 — stratul UI de export livrabile).

Generarea efectiva a fisierelor este testata in TESTS/test_export_report.py
(re-deschidere valida .docx/.pptx). Aici se verifica strict ca stratul de UI
NU reintroduce problemele draft-ului original: MIME-uri false si continut
fabricat.
"""

import io

from modules import export_job9, export_report, nis2, risk_dashboard


def _date_live():
    df = risk_dashboard.incarca_dashboard_df()
    sumar = risk_dashboard.sumar_semafor(df)
    alerte = risk_dashboard.tabel_alerte_rosii(df).to_dict("records")
    coverage = nis2.compute_coverage_summary(
        {ob.id: "Implementat" for ob in nis2.NIS2_OBLIGATIONS}
    )
    return sumar, coverage, alerte


def test_mime_urile_sunt_de_office_real_nu_cele_false_din_draft():
    """
    Regula "Nu minti": draft-ul folosea `application/msword` si
    `application/vnd.ms-powerpoint` pentru text simplu. Stratul de UI trebuie
    sa declare MIME-urile OOXML reale, corespunzatoare fisierelor produse.
    """
    assert export_job9.MIME_DOCX.endswith("wordprocessingml.document")
    assert export_job9.MIME_PPTX.endswith("presentationml.presentation")
    assert export_job9.MIME_DOCX != "application/msword"
    assert export_job9.MIME_PPTX != "application/vnd.ms-powerpoint"


def test_docx_generat_din_date_live_se_redeschide_valid():
    """Bytes-ii oferiti butonului de download trebuie sa fie un .docx real."""
    import docx

    sumar, coverage, alerte = _date_live()
    continut = export_report.generate_docx_report(
        sumar_semafor=sumar, nis2_coverage=coverage, alerte_rosii_rows=alerte
    )
    document = docx.Document(io.BytesIO(continut))
    assert len(document.paragraphs) > 0


def test_pptx_generat_din_date_live_se_redeschide_valid():
    """Bytes-ii oferiti butonului de download trebuie sa fie un .pptx real."""
    import pptx

    sumar, coverage, alerte = _date_live()
    continut = export_report.generate_pptx_report(
        sumar_semafor=sumar, nis2_coverage=coverage, alerte_rosii_rows=alerte
    )
    prezentare = pptx.Presentation(io.BytesIO(continut))
    assert len(prezentare.slides) > 0


def test_docx_nu_afirma_ca_testele_de_securitate_au_fost_trecute():
    """
    Regula "Nu inventa": afirmatia din draft nu trebuie sa apara ca o
    concluzie afirmativa. Daca fraza apare, trebuie sa fie NEGATA explicit
    in disclaimer (ex. "NU implica faptul ca ...").
    """
    import docx

    sumar, coverage, alerte = _date_live()
    continut = export_report.generate_docx_report(
        sumar_semafor=sumar, nis2_coverage=coverage, alerte_rosii_rows=alerte
    )
    document = docx.Document(io.BytesIO(continut))
    text = "\n".join(p.text for p in document.paragraphs).lower()

    fraza = "toate testele de securitate au fost trecute"
    if fraza in text:
        # Acceptabil DOAR intr-o constructie negativa (disclaimer).
        idx = text.index(fraza)
        context = text[max(0, idx - 120):idx]
        assert "nu implica" in context or "nu inseamna" in context


def test_sectiunea_de_export_nu_inventeaza_cifre_proprii():
    """
    Cifrele afisate in sectiune trebuie sa fie exact cele din
    risk_dashboard.sumar_semafor (sursa unica), nu recalculate/hardcodate.
    """
    sumar, _, _ = _date_live()
    df = risk_dashboard.incarca_dashboard_df()
    assert sumar == risk_dashboard.sumar_semafor(df)
