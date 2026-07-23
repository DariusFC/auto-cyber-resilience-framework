"""
modules/export_report.py

Export REAL (nu text simplu cu extensie falsa) al raportului executiv in
formatele DOCX (Word) si PPTX (PowerPoint), pentru tab-ul dedicat JOB 9.

Context — de ce exista acest modul (vezi runbook.md, sesiunea JOB 9):
scriptul primit initial de la utilizator genera fisiere ".doc"/".ppt" care
erau de fapt text simplu (b"Raport Executiv...") cu extensie falsa — Word/
PowerPoint nu le pot deschide corect ca documente reale. Continea si
afirmatia "Toate testele de securitate au fost trecute" — o confuzie intre
teste unitare de cod si postura reala de securitate, inselatoare pentru un
CEO/CIO. Acest modul NU repeta nicio afirmatie de acest fel.

Ambele functii de mai jos:
  - folosesc biblioteci reale de generare Office (python-docx / python-pptx),
    producand fisiere .docx/.pptx valide, redeschidere-testabile;
  - construiesc continutul EXCLUSIV din date deja calculate in aplicatie
    (sumar semafor din modules/risk_dashboard.sumar_semafor, legatura de
    impact financiar din modules/risk_dashboard.leaga_impact_fair via
    tabel_alerte_rosii, obligatii NIS2 din modules/nis2 si scenarii validate
    din modules/threat_model) — nicio cifra sau afirmatie noua nu este
    inventata aici;
  - includ disclaimer-ul explicit "date ilustrative POC academic".
"""

from datetime import date
from io import BytesIO
from typing import Dict, List, Optional

from docx import Document
from docx.shared import Pt
from pptx import Presentation
from pptx.util import Pt as PptxPt

from modules import nis2, threat_model

DISCLAIMER_TEXT = (
    "Date ilustrative — proiect POC academic. Acest document este generat in "
    "cadrul unui proiect de masterat in Securitate Cibernetica si NU contine "
    "date reale de productie ale Aumovio. Toate cifrele de risc provin din "
    "ipoteze demonstrative si formule de calcul vizibile in cod "
    "(modules/simple_fair.py, modules/risk_dashboard.py), nu din masuratori "
    "reale de sistem. Acest document nu contine nicio afirmatie despre "
    "rezultatul unor teste de securitate si nu constituie o validare a "
    "posturii reale de securitate a organizatiei."
)


def _fair_lines(alerte_rosii_rows: Optional[List[Dict]]) -> List[str]:
    """
    Deriva liniile textuale de impact financiar FAIR dintr-un tabel deja
    calculat (ex. risk_dashboard.tabel_alerte_rosii(df).to_dict("records")),
    care la randul lui foloseste risk_dashboard.leaga_impact_fair() pentru
    fiecare alerta din banda Rosie. Nu se calculeaza nimic nou aici.
    """
    if not alerte_rosii_rows:
        return [
            "Nicio alerta din banda Rosie (Critical/High CVSS) in feed-ul "
            "curent, deci nicio legatura FAIR de afisat."
        ]
    linii = []
    for rand in alerte_rosii_rows:
        cve = rand.get("CVE", "N/A")
        scenariu = rand.get("Scenariu FAIR legat", "N/A")
        impact = rand.get("Impact estimat (EUR/an)", "N/A")
        sufix = "" if str(impact).strip().upper().startswith("N/A") else " EUR/an"
        linii.append(
            f"{cve}: scenariu FAIR = {scenariu}; impact estimat = {impact}{sufix}"
        )
    return linii


def generate_docx_report(
    sumar_semafor: Dict[str, int],
    nis2_coverage: Dict,
    alerte_rosii_rows: Optional[List[Dict]] = None,
) -> bytes:
    """
    Genereaza un raport executiv DOCX REAL (python-docx), din date deja
    calculate in aplicatie:
      - sumar_semafor: rezultatul modules.risk_dashboard.sumar_semafor(df)
      - nis2_coverage: rezultatul modules.nis2.compute_coverage_summary(...)
      - alerte_rosii_rows: rezultatul modules.risk_dashboard.tabel_alerte_rosii(df)
        convertit in lista de dict-uri (.to_dict("records")), care contine
        legatura de impact financiar FAIR deja calculata prin leaga_impact_fair.

    Returneaza bytes-ii fisierului .docx (re-deschidere valida cu
    docx.Document(io.BytesIO(...))).
    """
    document = Document()

    document.add_heading(
        "Raport executiv — Automotive Cyber Risk & Threat Modeling (POC)",
        level=0,
    )
    document.add_paragraph(f"Data generarii: {date.today().isoformat()}")

    disclaimer_paragraph = document.add_paragraph()
    disclaimer_run = disclaimer_paragraph.add_run(DISCLAIMER_TEXT)
    disclaimer_run.italic = True
    disclaimer_run.font.size = Pt(9)

    document.add_heading("1. Sumar semafor de risc (calculat din feed-ul OSINT curent)", level=1)
    document.add_paragraph(
        f"Total inregistrari analizate: {sumar_semafor.get('total', 0)}"
    )
    tabel_semafor = document.add_table(rows=1, cols=2)
    tabel_semafor.style = "Light List Accent 1"
    hdr = tabel_semafor.rows[0].cells
    hdr[0].text = "Nivel semafor"
    hdr[1].text = "Numar inregistrari"
    for nivel_label, cheie in (
        ("Rosu (Critical/High CVSS)", "Rosu"),
        ("Galben (Medium CVSS)", "Galben"),
        ("Verde (Low CVSS)", "Verde"),
    ):
        rand = tabel_semafor.add_row().cells
        rand[0].text = nivel_label
        rand[1].text = str(sumar_semafor.get(cheie, 0))
    if sumar_semafor.get("unmapped_r155", 0):
        document.add_paragraph(
            f"Din total, {sumar_semafor['unmapped_r155']} inregistrari au categoria "
            "R155 'UNMAPPED' (fara corespondenta directa in taxonomia folosita in acest POC)."
        )

    document.add_heading("2. Impact financiar ilustrativ (Open FAIR simplificat)", level=1)
    document.add_paragraph(
        "Legatura dintre alertele din banda Rosie si impactul financiar este "
        "documentata explicit — daca nu exista o legatura verificata intre "
        "tehnica de atac si un scenariu FAIR, campul ramane N/A (nu se inventeaza o suma)."
    )
    for linie in _fair_lines(alerte_rosii_rows):
        document.add_paragraph(linie, style="List Bullet")

    document.add_heading("3. Obligatii NIS2 (auto-evaluare)", level=1)
    document.add_paragraph(f"Profil POC: {nis2.PROFIL_ENTITATE}, {nis2.PROFIL_SECTOR}.")
    document.add_paragraph(nis2.PROFIL_DISCLAIMER)
    document.add_paragraph(
        f"Obligatii totale: {nis2_coverage.get('total', 0)} | "
        f"Implementate: {nis2_coverage.get('implementat', 0)} | "
        f"Partial: {nis2_coverage.get('partial', 0)} | "
        f"Neimplementate: {nis2_coverage.get('neimplementat', 0)} | "
        f"Procent acoperire: {nis2_coverage.get('procent_acoperire', 0.0)}%"
    )

    document.add_heading("4. Threat model — SQL, AI si risc post-quantum", level=1)
    document.add_paragraph(
        "Clasele de atac sunt documentate, dar acest POC nu demonstreaza o "
        "vulnerabilitate Aumovio. SQL injection, prompt injection si riscul "
        "post-quantum sunt familii diferite; probabilitatea si expunerea "
        "organizatiei nu sunt estimate fara inventar si testare autorizata."
    )
    tabel_threat = document.add_table(rows=1, cols=4)
    tabel_threat.style = "Light List Accent 1"
    hdr_threat = tabel_threat.rows[0].cells
    hdr_threat[0].text = "Scenariu"
    hdr_threat[1].text = "Orizont"
    hdr_threat[2].text = "Dovezi"
    hdr_threat[3].text = "R155"
    for scenariu in threat_model.SCENARII:
        rand = tabel_threat.add_row().cells
        rand[0].text = f"{scenariu.id_scenariu} — {scenariu.nume}"
        rand[1].text = scenariu.orizont
        rand[2].text = scenariu.statut_dovezi
        rand[3].text = (
            f"{scenariu.categorie_r155} ({scenariu.statut_mapare_r155})"
        )

    document.add_heading("5. Standarde de referinta", level=1)
    document.add_paragraph(
        "Nucleu: UN R155 Annex 5, NIS2 (OUG 155/2024), Open FAIR. "
        "Threat model: MITRE CAPEC/CWE, MITRE ATLAS, OWASP si NIST PQC."
    )

    document.add_paragraph(
        "Document generat automat de aplicatia POC. Nu constituie o evaluare "
        "oficiala de conformitate si nu trebuie folosit ca atare."
    )

    buffer = BytesIO()
    document.save(buffer)
    return buffer.getvalue()


def generate_pptx_report(
    sumar_semafor: Dict[str, int],
    nis2_coverage: Dict,
    alerte_rosii_rows: Optional[List[Dict]] = None,
) -> bytes:
    """
    Genereaza o prezentare executiva PPTX REALA (python-pptx), 5 slide-uri
    (Overview, Semafor risc, Cuantificare FAIR, Threat Model, Concluzii), din aceleasi
    date deja calculate in aplicatie ca generate_docx_report() de mai sus.

    Returneaza bytes-ii fisierului .pptx (re-deschidere valida cu
    pptx.Presentation(io.BytesIO(...))).
    """
    presentation = Presentation()
    layout_titlu_continut = presentation.slide_layouts[1]

    # Slide 1 — Overview
    slide1 = presentation.slides.add_slide(layout_titlu_continut)
    slide1.shapes.title.text = "Automotive Cyber Risk & Threat Modeling (POC)"
    body1 = slide1.placeholders[1].text_frame
    body1.text = f"Data generarii: {date.today().isoformat()}"
    p = body1.add_paragraph()
    p.text = DISCLAIMER_TEXT
    p.font.size = PptxPt(11)
    p = body1.add_paragraph()
    p.text = "Standarde de referinta: UN R155 Annex 5, NIS2 (OUG 155/2024), Open FAIR."

    # Slide 2 — Semafor risc
    slide2 = presentation.slides.add_slide(layout_titlu_continut)
    slide2.shapes.title.text = "Semafor de risc (calculat din feed-ul OSINT curent)"
    body2 = slide2.placeholders[1].text_frame
    body2.text = f"Total inregistrari analizate: {sumar_semafor.get('total', 0)}"
    for nivel_label, cheie in (
        ("Rosu (Critical/High CVSS)", "Rosu"),
        ("Galben (Medium CVSS)", "Galben"),
        ("Verde (Low CVSS)", "Verde"),
    ):
        p = body2.add_paragraph()
        p.text = f"{nivel_label}: {sumar_semafor.get(cheie, 0)}"
    if sumar_semafor.get("unmapped_r155", 0):
        p = body2.add_paragraph()
        p.text = f"UNMAPPED R155: {sumar_semafor['unmapped_r155']} inregistrari"

    # Slide 3 — Cuantificare FAIR
    slide3 = presentation.slides.add_slide(layout_titlu_continut)
    slide3.shapes.title.text = "Impact financiar ilustrativ (Open FAIR simplificat)"
    body3 = slide3.placeholders[1].text_frame
    linii_fair = _fair_lines(alerte_rosii_rows)
    body3.text = linii_fair[0]
    for linie in linii_fair[1:]:
        p = body3.add_paragraph()
        p.text = linie

    # Slide 4 — Threat model, fara probabilitati sau expuneri inventate
    slide4 = presentation.slides.add_slide(layout_titlu_continut)
    slide4.shapes.title.text = "Threat model — SQL, AI si risc post-quantum"
    body4 = slide4.placeholders[1].text_frame
    body4.text = (
        "Clase documentate; nu reprezinta dovada unei vulnerabilitati Aumovio "
        "si nu includ probabilitati inventate."
    )
    for scenariu in threat_model.SCENARII:
        p = body4.add_paragraph()
        p.text = (
            f"{scenariu.id_scenariu}: {scenariu.nume} | "
            f"{scenariu.statut_dovezi} | R155 {scenariu.categorie_r155}"
        )

    # Slide 5 — Concluzii (NIS2 + disclaimer, fara afirmatii nefondate)
    slide5 = presentation.slides.add_slide(layout_titlu_continut)
    slide5.shapes.title.text = "Concluzii — acoperire NIS2 si stadiu POC"
    body5 = slide5.placeholders[1].text_frame
    body5.text = f"Profil POC: {nis2.PROFIL_ENTITATE}, {nis2.PROFIL_SECTOR}."
    p = body5.add_paragraph()
    p.text = (
        f"Acoperire NIS2: {nis2_coverage.get('implementat', 0)} implementate / "
        f"{nis2_coverage.get('partial', 0)} partial / "
        f"{nis2_coverage.get('neimplementat', 0)} neimplementate din "
        f"{nis2_coverage.get('total', 0)} obligatii "
        f"({nis2_coverage.get('procent_acoperire', 0.0)}% acoperire)."
    )
    p = body5.add_paragraph()
    p.text = (
        "Acest POC demonstreaza conceptul de corelare R155/NIS2/Open FAIR pe "
        "date ilustrative; nu constituie o evaluare de conformitate si nu "
        "reprezinta o validare a posturii reale de securitate."
    )

    buffer = BytesIO()
    presentation.save(buffer)
    return buffer.getvalue()
