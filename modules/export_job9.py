"""
modules/export_job9.py

Sectiunea Streamlit de export livrabile finale (JOB 9) — sesiunea 14.

ATENTIE — acest modul contine DOAR stratul de UI (butoanele de download).
Generarea efectiva a fisierelor este delegata lui `modules/export_report.py`,
care produce documente Office REALE (python-docx / python-pptx). Nu se
duplica logica de generare aici.

Context: utilizatorul a furnizat un draft (`render_job9_export_section`) cu
doua butoane de download pentru "Raport Word" (.doc) si "Prezentare PPT"
(.ppt). Draft-ul a fost pastrat ca UX (sectiune dedicata, doua butoane, una
langa alta) dar CORECTAT pe fond — acelasi tratament aplicat draft-ului
"Gemini" (JOB 6) si draft-ului SHA-256 (JOB 7):

CORECTIA 1 — continut fabricat (regula "Nu inventa"):
    Draft-ul scria in raport, hardcodat:
        "Status: Finalizat"
        "Evaluare: Toate testele de securitate au fost trecute."
    Aceasta este o AFIRMATIE DE CONFORMITATE FABRICATA. Testele din TESTS/
    sunt teste unitare de cod, NU teste de securitate ale unui produs; a le
    prezenta unui CEO/CIO drept "toate testele de securitate au fost trecute"
    este inselator. Exact acest tip de KPI fabricat intr-un raport a fost
    motivul respingerii din sesiunea 3.
    CORECTAT: continutul este construit exclusiv din date deja calculate in
    aplicatie (semafor CVSS live, acoperire NIS2, legatura FAIR unde exista
    documentata), iar `export_report.DISCLAIMER_TEXT` neaga EXPLICIT acea
    interpretare gresita.

CORECTIA 2 — formate de fisier false (regula "Nu minti"):
    Draft-ul trimitea text simplu (`b"Raport Executiv..."`) sub numele
    `.doc`/`.ppt`, cu MIME `application/msword` si
    `application/vnd.ms-powerpoint`. Acele fisiere NU sunt documente Word /
    PowerPoint — Word/PowerPoint le semnaleaza drept corupte la deschidere.
    CORECTAT: se genereaza fisiere .docx/.pptx REALE, validate prin
    re-deschidere in TESTS/test_export_report.py.

CORECTIA 3 — slide-uri deconectate de date:
    Draft-ul avea titluri de slide fixe ("Slide 1: Overview..."). CORECTAT:
    slide-urile sunt populate din feed-ul OSINT curent.

Fara apeluri de retea (invariantul "zero retea" se pastreaza).
"""

from datetime import date

MIME_DOCX = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
MIME_PPTX = "application/vnd.openxmlformats-officedocument.presentationml.presentation"


def render_job9_export_section() -> None:
    """
    Sectiune Streamlit de export livrabile finale (JOB 9).

    Pastreaza UX-ul draft-ului original (doua butoane de download, una langa
    alta), dar exporta continut REAL si formate ONESTE — vezi corectiile 1-3
    din docstring-ul de modul.
    """
    import streamlit as st

    from modules import export_report, nis2, risk_dashboard

    st.header("Livrabile finale (JOB 9)")
    st.markdown(
        "Export al raportului executiv si al prezentarii pentru management, "
        "construite din datele **live** ale sesiunii curente."
    )
    st.info(
        "Fisierele generate sunt documente Office **reale** (.docx / .pptx), "
        "nu text redenumit cu extensie de Word/PowerPoint. Continutul provine "
        "exclusiv din datele calculate in aplicatie — nicio afirmatie de "
        "conformitate nu este fabricata."
    )

    # Date live (aceeasi sursa ca tab-ul "Dashboard Risc & Alerte").
    df = risk_dashboard.incarca_dashboard_df()
    sumar = risk_dashboard.sumar_semafor(df)
    alerte_rows = risk_dashboard.tabel_alerte_rosii(df).to_dict("records")
    nis2_coverage = nis2.compute_coverage_summary(st.session_state.nis2_status)

    col1, col2, col3 = st.columns(3)
    col1.metric("Alerte rosii (CVSS >= 7.0)", sumar["Rosu"])
    col2.metric("Alerte galbene (4.0-6.9)", sumar["Galben"])
    col3.metric("Fara mapare R155", sumar["unmapped_r155"])

    stamp = date.today().isoformat()

    col_docx, col_pptx = st.columns(2)

    with col_docx:
        st.download_button(
            label="Descarca raport executiv (.docx)",
            data=export_report.generate_docx_report(
                sumar_semafor=sumar,
                nis2_coverage=nis2_coverage,
                alerte_rosii_rows=alerte_rows,
            ),
            file_name=f"Raport_Executiv_POC_{stamp}.docx",
            mime=MIME_DOCX,
            width="stretch",
        )

    with col_pptx:
        st.download_button(
            label="Descarca prezentare management (.pptx)",
            data=export_report.generate_pptx_report(
                sumar_semafor=sumar,
                nis2_coverage=nis2_coverage,
                alerte_rosii_rows=alerte_rows,
            ),
            file_name=f"Prezentare_Management_POC_{stamp}.pptx",
            mime=MIME_PPTX,
            width="stretch",
        )

    st.caption(
        "Limite declarate in ambele livrabile: datele OSINT sunt sintetice "
        "(CVE-uri fictive), categoriile de risc AI apar ca UNMAPPED fata de "
        "R155 (Annex 5 este anterior amenintarilor GenAI, acoperite aici prin "
        "MITRE ATLAS), iar acest material nu constituie o evaluare oficiala "
        "de conformitate."
    )
