"""
modules/reports.py

Generarea unui raport executiv in format Markdown, pe baza exclusiva a
datelor introduse/calculate in sesiunea curenta a aplicatiei (inventar de
active, statusul de acoperire NIS2, rezultatele simularii Open FAIR).

Nu contine niciun KPI hardcodat — toate cifrele afisate provin din
parametrii/rezultatele calculate in modules/fair.py, modules/nis2.py si
modules/assets.py, transmise ca argumente acestei functii.
"""

from datetime import date
from typing import Dict, List, Optional

from modules import nis2

DISCLAIMER = (
    "> **Date ilustrative — proiect POC academic.** Acest raport este generat "
    "in cadrul unui proiect de masterat in Securitate Cibernetica si NU "
    "contine date reale de productie ale Aumovio. Toate cifrele de risc sunt "
    "rezultatul unor ipoteze demonstrative si al unor formule de calcul "
    "vizibile in cod (modules/fair.py), nu masuratori reale de sistem."
)


def _dicts_to_markdown_table(rows: List[dict]) -> str:
    """Construieste un tabel Markdown simplu dintr-o lista de dict-uri, fara dependente suplimentare."""
    if not rows:
        return ""
    headers = list(rows[0].keys())
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(row.get(h, "")) for h in headers) + " |")
    return "\n".join(lines)


def generate_executive_report(
    asset_summary: Dict,
    nis2_coverage: Dict,
    fair_summary: Optional[Dict] = None,
    fair_scenario_name: Optional[str] = None,
    ipi_table: Optional[List[dict]] = None,
) -> str:
    """Construieste raportul executiv Markdown din datele calculate in sesiune."""
    linii = []
    linii.append("# Raport executiv — Automotive Cyber Risk & Threat Modeling (POC)")
    linii.append("")
    linii.append(f"Data generarii: {date.today().isoformat()}")
    linii.append("")
    linii.append(DISCLAIMER)
    linii.append("")

    linii.append("## 1. Inventar de active (ilustrativ)")
    linii.append("")
    total = asset_summary.get("total_active", 0)
    linii.append(f"Numar total de active in inventar: **{total}**")
    linii.append("")
    pe_criticitate = asset_summary.get("pe_criticitate", {})
    if pe_criticitate:
        linii.append("Distributie pe nivel de criticitate (calculata din inventarul curent):")
        linii.append("")
        for nivel, count in pe_criticitate.items():
            linii.append(f"- {nivel}: {count}")
        linii.append("")

    linii.append("## 2. Acoperire obligatii NIS2 (auto-evaluare)")
    linii.append("")
    linii.append(f"Profil POC: {nis2.PROFIL_ENTITATE}, {nis2.PROFIL_SECTOR}.")
    linii.append(nis2.PROFIL_DISCLAIMER)
    linii.append("")
    linii.append(
        f"- Obligatii totale evaluate: {nis2_coverage.get('total', 0)}\n"
        f"- Implementate: {nis2_coverage.get('implementat', 0)}\n"
        f"- Partial implementate: {nis2_coverage.get('partial', 0)}\n"
        f"- Neimplementate: {nis2_coverage.get('neimplementat', 0)}\n"
        f"- Procent de acoperire (calculat, formula: implementat=1pct, partial=0.5pct din total): "
        f"**{nis2_coverage.get('procent_acoperire', 0.0)}%**"
    )
    linii.append("")

    if fair_summary:
        linii.append("## 3. Analiza cuantificata de risc — Open FAIR (Monte Carlo)")
        linii.append("")
        if fair_scenario_name:
            linii.append(f"Scenariu evaluat: **{fair_scenario_name}**")
            linii.append("")
        linii.append(
            "Rezultatele de mai jos provin direct din simularea Monte Carlo "
            "(modules/fair.py), pe baza parametrilor PERT introdusi/ajustati in sesiune:"
        )
        linii.append("")
        linii.append(f"- Pierdere anuala asteptata (ALE) — medie: **{fair_summary['ale_mediu']:,.0f} EUR**")
        linii.append(f"- ALE — mediana: {fair_summary['ale_mediana']:,.0f} EUR")
        linii.append(f"- ALE — percentila 10: {fair_summary['ale_p10']:,.0f} EUR")
        linii.append(f"- ALE — percentila 90: {fair_summary['ale_p90']:,.0f} EUR")
        linii.append(f"- ALE — percentila 95: {fair_summary['ale_p95']:,.0f} EUR")
        linii.append(f"- Frecventa medie a evenimentelor de pierdere (LEF): {fair_summary['lef_mediu']:.3f} / an")
        linii.append("")

    if ipi_table:
        linii.append("## 4. Mapare ilustrativa Indirect Prompt Injection -> risc AI over-privileged")
        linii.append("")
        linii.append(_dicts_to_markdown_table(ipi_table))
        linii.append("")
        linii.append(
            "_Notele: tabel static, analiza calitativa — fara detectie automata "
            "in acest POC._"
        )
        linii.append("")

    linii.append("## 5. Standarde de referinta")
    linii.append("")
    linii.append(
        "Nucleu obligatoriu al analizei: **UN R155 Annex 5**, **NIS2 (OUG 155/2024)**, "
        "**Open FAIR**. Referinte secundare/optionale mentionate in aplicatie: "
        "ISO/SAE 21434, ISO 27001, TISAX, VSOC."
    )
    linii.append("")
    linii.append("---")
    linii.append(
        "_Document generat automat de aplicatia POC. Nu constituie o evaluare "
        "oficiala de conformitate si nu trebuie folosit ca atare._"
    )

    return "\n".join(linii)
