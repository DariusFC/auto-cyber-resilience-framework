"""
TESTS/test_export_report.py

Teste pentru exportul REAL DOCX/PPTX (modules/export_report.py, JOB 9).

Confirma ca bytes-ii intorsi de generate_docx_report()/generate_pptx_report()
sunt fisiere Office REALE, redeschidere-testabile — NU text simplu cu
extensie falsa (docx.Document/pptx.Presentation ridica exceptie daca
continutul nu e un fisier OOXML valid).
"""

import io

import docx
import pptx

from modules import export_report, nis2, risk_dashboard


def _sumar_semafor_esantion():
    return {"Rosu": 2, "Galben": 3, "Verde": 5, "total": 10, "unmapped_r155": 1}


def _nis2_coverage_esantion():
    return nis2.compute_coverage_summary({})


def _alerte_rosii_esantion():
    return [
        {
            "Nivel": "\U0001F534 Rosu",
            "CVE": "CVE-2026-AUMO-005",
            "Componenta": "Backup server",
            "Categorie R155": "R155-C1",
            "Impact Business": "Risc de acces neautorizat...",
            "CVSS": 9.8,
            "Scenariu FAIR legat": "Ransomware tip Continental 2022 (ilustrativ)",
            "Impact estimat (EUR/an)": "123,456",
        }
    ]


def test_generate_docx_report_produce_un_docx_real_redeschidere_valid():
    data = export_report.generate_docx_report(
        sumar_semafor=_sumar_semafor_esantion(),
        nis2_coverage=_nis2_coverage_esantion(),
        alerte_rosii_rows=_alerte_rosii_esantion(),
    )
    assert isinstance(data, bytes)
    assert len(data) > 0

    document = docx.Document(io.BytesIO(data))
    text_complet = "\n".join(p.text for p in document.paragraphs)
    assert "date ilustrative" in text_complet.lower() or "ilustrative" in text_complet.lower()
    assert "toate testele de securitate au fost trecute" not in text_complet.lower()
    assert "Threat model" in text_complet
    assert "nu demonstreaza o vulnerabilitate Aumovio" in text_complet


def test_generate_docx_report_fara_alerte_rosii_nu_pica():
    data = export_report.generate_docx_report(
        sumar_semafor={"Rosu": 0, "Galben": 0, "Verde": 0, "total": 0, "unmapped_r155": 0},
        nis2_coverage=_nis2_coverage_esantion(),
        alerte_rosii_rows=None,
    )
    document = docx.Document(io.BytesIO(data))
    assert len(document.paragraphs) > 0


def test_generate_pptx_report_produce_un_pptx_real_redeschidere_valid():
    data = export_report.generate_pptx_report(
        sumar_semafor=_sumar_semafor_esantion(),
        nis2_coverage=_nis2_coverage_esantion(),
        alerte_rosii_rows=_alerte_rosii_esantion(),
    )
    assert isinstance(data, bytes)
    assert len(data) > 0

    presentation = pptx.Presentation(io.BytesIO(data))
    assert len(list(presentation.slides)) >= 5

    text_complet = []
    for slide in presentation.slides:
        for shape in slide.shapes:
            if shape.has_text_frame:
                text_complet.append(shape.text_frame.text)
    text_complet_joined = "\n".join(text_complet).lower()
    assert "ilustrative" in text_complet_joined
    assert "toate testele de securitate au fost trecute" not in text_complet_joined
    assert "threat model" in text_complet_joined
    assert "nu reprezinta dovada unei vulnerabilitati aumovio" in text_complet_joined


def test_generate_pptx_report_are_cinci_slide_uri_inclusiv_threat_model():
    data = export_report.generate_pptx_report(
        sumar_semafor=_sumar_semafor_esantion(),
        nis2_coverage=_nis2_coverage_esantion(),
        alerte_rosii_rows=_alerte_rosii_esantion(),
    )
    presentation = pptx.Presentation(io.BytesIO(data))
    assert len(list(presentation.slides)) == 5


def test_liniile_fair_nu_adauga_eur_dupa_na():
    linii = export_report._fair_lines(
        [
            {
                "CVE": "CVE-TEST",
                "Scenariu FAIR legat": "N/A (fara legatura documentata)",
                "Impact estimat (EUR/an)": "N/A",
            }
        ]
    )
    assert "N/A EUR/an" not in linii[0]


def test_export_functioneaza_cu_date_reale_din_risk_dashboard():
    """Foloseste date REALE calculate din feed-ul OSINT curent (nu esantion static)."""
    df = risk_dashboard.incarca_dashboard_df()
    sumar = risk_dashboard.sumar_semafor(df)
    alerte_rosii_rows = risk_dashboard.tabel_alerte_rosii(df).to_dict("records")
    nis2_coverage = nis2.compute_coverage_summary({})

    docx_data = export_report.generate_docx_report(sumar, nis2_coverage, alerte_rosii_rows)
    pptx_data = export_report.generate_pptx_report(sumar, nis2_coverage, alerte_rosii_rows)

    docx.Document(io.BytesIO(docx_data))
    pptx.Presentation(io.BytesIO(pptx_data))
