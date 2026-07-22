"""
modules/roadmap.py

Tab "Viziune Strategica / Roadmap" (Job 9).

Continut STRICT descriptiv, marcat explicit ca directie viitoare posibila
(roadmap), NU ca functionalitate deja implementata in acest POC. Nu se
declara nicaieri ca aplicatia este "100% finalizata" — o autoevaluare de
acest fel nu are ce cauta intr-o aplicatie si ar induce in eroare cititorul
asupra stadiului real al proiectului (un POC academic de disertatie).
In loc de asta, se mentioneaza neutru ca POC-ul demonstreaza conceptul
(corelarea R155 / NIS2 / Open FAIR) pe date ilustrative, fara pretentia de
a fi un produs finalizat/productizat.
"""

ROADMAP_ITEMS = [
    {
        "titlu": "OSINT live (feed dinamic, nu doar JSON static)",
        "descriere": (
            "In acest POC, modules/osint.py citeste dintr-un fisier JSON "
            "static ilustrativ (_data/osint_feed.json). O extensie viitoare "
            "ar conecta surse OSINT reale (ex. NVD/CVE feeds, avize CERT) "
            "printr-un job programat, cu validare si deduplicare."
        ),
    },
    {
        "titlu": "Integrare SIEM / XDR",
        "descriere": (
            "Momentan alertele sunt simulate la cerere (tab 'Simulare "
            "Incidente'). O directie viitoare ar ingesta evenimente reale "
            "dintr-un SIEM/XDR (ex. corelare de log-uri, detectii EDR) si "
            "ar recalcula automat banda de risc (semafor CVSS) si expunerea "
            "FAIR pe baza de evenimente live, nu de click manual."
        ),
    },
    {
        "titlu": "Telemetrie connected cars",
        "descriere": (
            "Corelarea cu date reale de telemetrie de la vehicule conectate "
            "(ex. anomalii CAN Bus detectate la bord, nu doar simulate) ar "
            "permite trecerea de la scenarii ilustrative (ca cel din tab-ul "
            "de simulare) la detectie efectiva pe flota."
        ),
    },
    {
        "titlu": "Rapoarte automate (recurente)",
        "descriere": (
            "Tab-ul 'Raport executiv' genereaza in prezent un raport la "
            "cerere, pentru sesiunea curenta. O extensie viitoare ar "
            "programa generarea si distributia periodica (ex. saptamanal) "
            "catre stakeholderi (CFO/CIO/juridic), fara interventie manuala."
        ),
    },
]

STADIU_ACTUAL_NOTA = (
    "Stadiu actual: acest POC demonstreaza conceptul de corelare intre "
    "UN R155 Annex 5, NIS2/OUG 155-2024 si Open FAIR, pe date ILUSTRATIVE, "
    "intr-un flux manual/interactiv (Streamlit). Elementele de mai sus sunt "
    "directii de dezvoltare viitoare, nu functionalitati implementate acum "
    "in acest proiect."
)


def render_roadmap_tab() -> None:
    """Render Streamlit pentru tab-ul 'Viziune Strategica / Roadmap' (Job 9)."""
    import streamlit as st

    st.subheader("Viziune Strategica / Roadmap (directii viitoare)")
    st.warning(
        "ATENTIE: continutul de mai jos descrie directii VIITOARE posibile "
        "de dezvoltare, NU functionalitati implementate in acest POC. Nimic "
        "din acest tab nu ruleaza efectiv in aplicatie."
    )
    st.info(STADIU_ACTUAL_NOTA)

    for item in ROADMAP_ITEMS:
        with st.expander(f"[Roadmap] {item['titlu']}"):
            st.write(item["descriere"])
