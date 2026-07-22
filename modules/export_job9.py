"""
modules/export_job9.py

Generare livrabile finale exportabile (JOB 9) — sesiunea 14.

Context: utilizatorul a furnizat un draft (`render_job9_export_section`) cu
doua butoane de download pentru "Raport Word" (.doc) si "Prezentare PPT"
(.ppt). Draft-ul a fost pastrat ca UX (doua butoane, sectiune dedicata de
export) dar CORECTAT pe fond, din trei motive documentate mai jos — acelasi
tratament aplicat draft-ului "Gemini" (JOB 6) si draft-ului SHA-256 (JOB 7).

CORECTIA 1 — continut fabricat (regula "Nu inventa"):
    Draft-ul scria in raport, hardcodat:
        "Status: Finalizat"
        "Evaluare: Toate testele de securitate au fost trecute."
    Aceasta este o AFIRMATIE DE CONFORMITATE FABRICATA. Nu exista nicio
    evaluare de securitate in acest POC care sa justifice "toate testele de
    securitate au fost trecute" — testele din TESTS/ sunt teste unitare de
    cod, NU teste de securitate ale unui produs. Exact acest tip de KPI
    fabricat intr-un raport a fost motivul respingerii din sesiunea 3.
    CORECTAT: raportul exportat este raportul REAL generat de
    `modules/reports.py::generate_executive_report()`, construit din datele
    live ale sesiunii (inventar, acoperire NIS2, rezultate Open FAIR).

CORECTIA 2 — formate de fisier false (regula "Nu minti"):
    Draft-ul trimitea text simplu (`b"Raport Executiv..."`) sub numele
    `.doc`/`.ppt`, cu MIME `application/msword` si
    `application/vnd.ms-powerpoint`. Acele fisiere NU sunt documente Word /
    PowerPoint — sunt text simplu cu extensie mincinoasa. Word si PowerPoint
    afiseaza avertisment de fisier corupt la deschidere.
    Bibliotecile care ar produce fisiere reale (`python-docx`, `python-pptx`)
    NU sunt instalate in acest mediu (verificat). CORECTAT: se exporta
    Markdown (`.md`) — format care se deschide corect, este citibil ca text,
    si poate fi importat/convertit in Word/PowerPoint de catre utilizator.
    Nu se pretinde un format pe care nu il producem.

CORECTIA 3 — slide-uri deconectate de date:
    Draft-ul avea titluri de slide fixe ("Slide 1: Overview..."), fara nicio
    legatura cu datele reale. CORECTAT: outline-ul de prezentare este
    construit LIVE din feed-ul OSINT curent (semafor CVSS, alerte rosii,
    expunere FAIR unde exista legatura documentata) — vezi
    `construieste_outline_prezentare()`.

Fara apeluri de retea (invariantul "zero retea" se pastreaza).
"""

from datetime import date
from typing import Optional

from modules import reports, risk_dashboard

# Extensii/MIME ONESTE: exportam ce producem cu adevarat (Markdown), nu
# etichetam text simplu drept Word/PowerPoint.
MIME_MARKDOWN = "text/markdown"

NOTA_FORMAT = (
    "Livrabilele se exporta in format **Markdown (.md)**, nu .doc/.ppt. "
    "Motiv: bibliotecile care produc fisiere Word/PowerPoint reale "
    "(`python-docx`, `python-pptx`) nu sunt instalate in acest mediu, iar "
    "un fisier text redenumit in `.doc`/`.ppt` NU este un document Word/"
    "PowerPoint — s-ar deschide cu avertisment de fisier corupt. Markdown "
    "se deschide corect si poate fi importat in Word/PowerPoint sau "
    "convertit (ex. `pandoc`)."
)


def construieste_outline_prezentare(
    fair_summary: Optional[dict] = None,
    fair_scenario_name: Optional[str] = None,
) -> str:
    """
    Construieste outline-ul de prezentare pentru management, LIVE din feed-ul
    OSINT curent (nu titluri de slide hardcodate, ca in draft-ul original).

    Cifrele provin din modules/risk_dashboard.py (semafor CVSS v3.1 FIRST.org)
    si, daca a fost rulata o simulare in sesiune, din rezultatele Open FAIR.
    Nicio cifra nu este inventata aici.
    """
    df = risk_dashboard.incarca_dashboard_df()
    sumar = risk_dashboard.sumar_semafor(df)
    alerte = risk_dashboard.tabel_alerte_rosii(df)

    linii = []
    linii.append("# Prezentare management — Cadru de Rezilienta Cibernetica Auto (POC)")
    linii.append("")
    linii.append(f"Data generarii: {date.today().isoformat()}")
    linii.append("")
    linii.append(reports.DISCLAIMER)
    linii.append("")

    linii.append("---")
    linii.append("## Slide 1 — Situatia curenta a riscului (calculat live)")
    linii.append("")
    linii.append(f"- Total vulnerabilitati analizate in feed: **{sumar['total']}**")
    linii.append(f"- Banda ROSIE (CVSS High/Critical, >= 7.0): **{sumar['Rosu']}**")
    linii.append(f"- Banda GALBENA (CVSS Medium, 4.0-6.9): **{sumar['Galben']}**")
    linii.append(f"- Banda VERDE (CVSS Low, < 4.0): **{sumar['Verde']}**")
    linii.append(
        f"- Fara corespondenta directa in taxonomia R155 (UNMAPPED): "
        f"**{sumar['unmapped_r155']}**"
    )
    linii.append("")
    linii.append(
        "_Benzile CVSS sunt cele oficiale din CVSS v3.1 Specification "
        "Document (FIRST.org), nu praguri alese arbitrar in acest POC._"
    )
    linii.append("")

    linii.append("---")
    linii.append("## Slide 2 — Alerte prioritare (banda rosie)")
    linii.append("")
    if alerte.empty:
        linii.append("Nicio alerta in banda rosie in feed-ul curent.")
    else:
        coloane = [
            "CVE", "Componenta", "Categorie R155", "CVSS",
            "Scenariu FAIR legat", "Impact estimat (EUR/an)",
        ]
        linii.append(reports._dicts_to_markdown_table(
            alerte[coloane].to_dict(orient="records")
        ))
        linii.append("")
        linii.append(
            "_'N/A' la impactul in EUR inseamna ca NU exista o legatura "
            "documentata intre acea tehnica si un scenariu FAIR cuantificat — "
            "nu se estimeaza o suma nefondata._"
        )
    linii.append("")

    linii.append("---")
    linii.append("## Slide 3 — Cuantificare financiara (Open FAIR)")
    linii.append("")
    if fair_summary:
        if fair_scenario_name:
            linii.append(f"Scenariu evaluat: **{fair_scenario_name}**")
            linii.append("")
        linii.append(
            f"- Pierdere anuala asteptata (ALE) — medie: "
            f"**{fair_summary['ale_mediu']:,.0f} EUR**"
        )
        linii.append(f"- ALE — percentila 90: {fair_summary['ale_p90']:,.0f} EUR")
        linii.append(f"- ALE — percentila 95: {fair_summary['ale_p95']:,.0f} EUR")
    else:
        linii.append(
            "Nu a fost rulata nicio simulare Open FAIR in aceasta sesiune. "
            "Rulati simularea in tab-ul 'Open FAIR' pentru a include cifre "
            "de cuantificare aici. (Nu se afiseaza cifre implicite inventate.)"
        )
    linii.append("")

    linii.append("---")
    linii.append("## Slide 4 — Limitele acestui POC (declarate explicit)")
    linii.append("")
    linii.append(
        "- Datele OSINT sunt **sintetice**, generate local; CVE-urile de forma "
        "`CVE-2026-AUMO-XXX` sunt fictive, nu vulnerabilitati publicate.\n"
        "- Categoriile de risc AI (prompt injection pe agenti/MCP) apar ca "
        "**UNMAPPED** fata de R155 pentru ca Annex 5 este anterior "
        "amenintarilor GenAI — sunt acoperite prin MITRE ATLAS, nu fortate "
        "intr-o categorie R155.\n"
        "- Testele din `TESTS/` sunt teste unitare de cod, **nu** teste de "
        "securitate ale unui produs real.\n"
        "- Acest material nu constituie o evaluare oficiala de conformitate."
    )
    linii.append("")

    return "\n".join(linii)


def render_job9_export_section() -> None:
    """
    Sectiune Streamlit de export livrabile finale (JOB 9).

    Pastreaza UX-ul draft-ului original (doua butoane de download, una langa
    alta), dar exporta continut REAL si formate ONESTE — vezi corectiile 1-3
    din docstring-ul de modul.
    """
    import streamlit as st

    from modules import assets, nis2, scenarios

    st.markdown("### Generare livrabile finale (JOB 9)")
    st.markdown(
        "Export al raportului executiv si al outline-ului de prezentare, "
        "construite din datele **live** ale sesiunii curente."
    )
    st.info(NOTA_FORMAT)

    # Date live din sesiune (aceeasi sursa ca tab-ul 'Raport executiv').
    asset_summary = assets.summarize(st.session_state.asset_df)
    nis2_coverage = nis2.compute_coverage_summary(st.session_state.nis2_status)
    fair_summary = st.session_state.get("fair_summary")
    fair_scenario_name = (
        st.session_state.fair_params.nume_scenariu
        if st.session_state.get("fair_results") is not None
        else None
    )

    if fair_summary is None:
        st.warning(
            "Nu a fost rulata o simulare Open FAIR in aceasta sesiune — "
            "livrabilele vor fi generate FARA sectiunea de cuantificare "
            "financiara (nu se completeaza cu cifre implicite inventate). "
            "Rulati simularea in tab-ul 'Open FAIR' pentru livrabile complete."
        )

    raport_md = reports.generate_executive_report(
        asset_summary=asset_summary,
        nis2_coverage=nis2_coverage,
        fair_summary=fair_summary,
        fair_scenario_name=fair_scenario_name,
        ipi_table=scenarios.ipi_mapping_table(),
    )
    prezentare_md = construieste_outline_prezentare(
        fair_summary=fair_summary,
        fair_scenario_name=fair_scenario_name,
    )

    col1, col2 = st.columns(2)

    with col1:
        st.download_button(
            label="Descarca raport executiv (.md)",
            data=raport_md.encode("utf-8"),
            file_name="Raport_Executiv_POC.md",
            mime=MIME_MARKDOWN,
            use_container_width=True,
        )

    with col2:
        st.download_button(
            label="Descarca outline prezentare (.md)",
            data=prezentare_md.encode("utf-8"),
            file_name="Prezentare_Management_POC.md",
            mime=MIME_MARKDOWN,
            use_container_width=True,
        )

    with st.expander("Previzualizare outline prezentare"):
        st.markdown(prezentare_md)
