"""
modules/stride_mapper.py

Clasificator STRIDE + matrice UN R155 Annex 5 la nivel de clauza (4.3.1-4.3.7).

Context (sesiunea 14): utilizatorul a furnizat un draft `aumovio_streamlit_app.py`
(app Streamlit separat) cu un "AI Threat Mapper". Draft-ul a fost pastrat ca
IDEE (STRIDE + matrice R155 la nivel de clauza + clasificare de text liber),
dar CORECTAT pe fond si INTEGRAT in aplicatia existenta in loc sa fie livrat
ca a doua aplicatie paralela. Motivele, documentate:

CORECTIA 1 — numerotarea clauzelor R155 era GRESITA (eroare majora):
    Draft-ul folosea:
        "4.3.2 Back-end servers"        -> corect este 4.3.1
        "4.3.4 In-vehicle networks"     -> 4.3.4 este "unintended human actions";
                                           retelele/canalele de comunicatie sunt 4.3.2
        "4.3.7 Update procedure"        -> corect este 4.3.3
        "4.3.6 External connectivity"   -> corect este 4.3.5
        "4.3.6 Communication channels"  -> corect este 4.3.2
        "4.3.6 Unintended consequences" -> corect este 4.3.4
    Adica eticheta "4.3.6" era folosita pentru TREI lucruri diferite in acelasi
    fisier. Numerotarea de mai jos (`R155_ANNEX5_CLAUSES`) este cea oficiala si
    este consistenta 1:1 cu taxonomia deja validata din `modules/r155.py`
    (R155-C1..C7), care ramane sursa unica de adevar pentru categorii.

CORECTIA 2 — "Dummy Data" care de fapt sunt CVE-uri REALE:
    Draft-ul eticheta datele drept "Dummy Data based on previous research", dar
    identificatorii sunt CVE-uri publicate real (verificate la sursa, vezi
    `status_verificare` pe fiecare intrare). A eticheta CVE-uri reale drept
    "dummy" este la fel de incorect ca a eticheta date sintetice drept reale.
    In plus, scorurile CVSS din draft NU au fost confirmate la NVD — sunt
    marcate explicit `cvss_verificat=False` si NU se afiseaza ca fapt.

CORECTIA 3 — "AI" care nu este AI (regula "Nu minti"):
    Draft-ul afisa "AI-Powered", spinner "AI Orchestrator analyzing threat
    vectors..." si un `time.sleep(2)` care SIMULA latenta de inferenta a unui
    model. Nu exista niciun model: este potrivire de cuvinte-cheie (if/elif).
    Latenta falsa a fost eliminata, iar UI-ul declara explicit ca este o
    euristica determinista, nu un LLM.

CORECTIA 4 — "real-time":
    Datele sunt o lista statica in cod (`@st.cache_data`), deci nu sunt
    "real-time". Formularea a fost eliminata.

Fara apeluri de retea (invariantul "zero retea" se pastreaza).
"""

from dataclasses import dataclass, field
from typing import Dict, List

from modules import r155

# --- UN R155 Annex 5, Part A — numerotarea OFICIALA a clauzelor -------------
# Corespondenta 1:1 cu modules/r155.py (sursa unica pentru descrieri).
R155_ANNEX5_CLAUSES: Dict[str, str] = {
    "4.3.1": "R155-C1",  # Threats regarding back-end servers
    "4.3.2": "R155-C2",  # Threats regarding communication channels
    "4.3.3": "R155-C3",  # Threats regarding update procedures
    "4.3.4": "R155-C4",  # Threats regarding unintended human actions
    "4.3.5": "R155-C5",  # Threats regarding external connectivity/connections
    "4.3.6": "R155-C6",  # Threats regarding vehicle data/code
    "4.3.7": "R155-C7",  # Potential vulnerabilities if not sufficiently protected
}

# Etichetele scurte in engleza, folosite in UI/grafice.
R155_CLAUSE_LABELS: Dict[str, str] = {
    "4.3.1": "4.3.1 Back-end servers",
    "4.3.2": "4.3.2 Communication channels",
    "4.3.3": "4.3.3 Update procedures",
    "4.3.4": "4.3.4 Unintended human actions",
    "4.3.5": "4.3.5 External connectivity",
    "4.3.6": "4.3.6 Vehicle data/code",
    "4.3.7": "4.3.7 Insufficient protection/hardening",
}


def clauza_to_categorie_r155(clauza: str) -> str:
    """Traduce o clauza Annex 5 (ex. '4.3.2') in ID-ul de categorie din modules/r155.py."""
    if clauza not in R155_ANNEX5_CLAUSES:
        raise ValueError(f"Clauza R155 Annex 5 necunoscuta: {clauza}")
    return R155_ANNEX5_CLAUSES[clauza]


def descriere_clauza(clauza: str) -> str:
    """Descrierea oficiala a clauzei, CITATA din modules/r155.py (nu retiparita)."""
    return r155.get_category_by_id(clauza_to_categorie_r155(clauza)).descriere


# --- STRIDE ----------------------------------------------------------------

STRIDE_CATEGORII = [
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
]


@dataclass(frozen=True)
class CveIntrare:
    """
    O vulnerabilitate reala, cu trasabilitate explicita a ceea ce a fost
    verificat si a ceea ce nu.
    """
    cve_id: str
    componenta: str
    clauza_r155: str
    stride: List[str]
    rezumat: str
    sursa_verificare: str
    status_verificare: str        # "VERIFICAT" | "NEVERIFICAT"
    cvss_verificat: bool = False  # niciun scor CVSS nu a fost confirmat la NVD
    cvss_declarat: float = field(default=None)


# CVE-uri REALE (nu "dummy"). Doar cele pentru care descrierea a fost regasita
# la o sursa consultabila sunt marcate VERIFICAT. Scorurile CVSS din draft-ul
# original NU au fost confirmate la NVD -> `cvss_verificat=False` peste tot,
# iar UI-ul nu le prezinta ca fapt.
CVE_REALE: List[CveIntrare] = [
    CveIntrare(
        cve_id="CVE-2026-54413",
        componenta="driftregion iso14229 (server UDS)",
        # Handler-ul vulnerabil e accesibil pe CAN / OBD-II / ISO-TP / DoIP,
        # deci amenintare pe canalele de comunicatie ale vehiculului.
        clauza_r155="4.3.2",
        stride=["Denial of Service", "Information Disclosure"],
        rezumat=(
            "Integer underflow in iso14229: un atacator remote neautentificat "
            "poate opri un server UDS printr-un singur octet 0x27 "
            "(SecurityAccess) si poate citi memorie dincolo de buffer-ul de "
            "receptie de 4 KB."
        ),
        sursa_verificare="NVD / SentinelOne vulnerability database",
        status_verificare="VERIFICAT",
    ),
    CveIntrare(
        cve_id="CVE-2026-22100",
        componenta="EVbee OCPP (statie de incarcare EV)",
        # Interfata externa de incarcare = conectivitate externa.
        clauza_r155="4.3.5",
        stride=["Tampering", "Elevation of Privilege"],
        rezumat=(
            "Command injection in mesajul OCPP DataTransfer 'ReserveLogin': "
            "permite executia de comenzi OS arbitrare ca root prin manipularea "
            "campului de date."
        ),
        sursa_verificare="NVD / Tenable / cve.org",
        status_verificare="VERIFICAT",
    ),
    CveIntrare(
        cve_id="CVE-2026-31513",
        componenta="Linux kernel — Bluetooth L2CAP",
        clauza_r155="4.3.2",
        stride=["Denial of Service"],
        rezumat=(
            "Inregistrare NVD existenta, dar detaliile tehnice NU au fost "
            "obtinute la verificare — clasificarea de mai jos este o ipoteza "
            "de lucru, nu un fapt confirmat."
        ),
        sursa_verificare="NVD (pagina exista; continut nerecuperat)",
        status_verificare="NEVERIFICAT",
    ),
]


# --- Clasificator euristic (NU este un model AI) ---------------------------

# Reguli deterministe de cuvinte-cheie. Ordinea conteaza: prima potrivire
# castiga. Aceasta NU este inferenta semantica — vezi CORECTIA 3.
REGULI_EURISTICE = [
    (("UDS", "ISO14229", "CAN", "ECU", "DOIP", "ISO-TP", "OBD"),
     "4.3.2", ["Tampering", "Denial of Service"]),
    (("OTA", "FIRMWARE UPDATE", "SOFTWARE UPDATE", "UPDATE PROCEDURE"),
     "4.3.3", ["Tampering", "Elevation of Privilege"]),
    (("BLUETOOTH", "L2CAP", "V2X", "V2V", "WIFI", "WI-FI", "TELEMATIC"),
     "4.3.2", ["Spoofing", "Information Disclosure"]),
    (("OCPP", "CHARGING", "AFTERMARKET", "DIAGNOSTIC PORT", "THIRD-PARTY"),
     "4.3.5", ["Tampering", "Elevation of Privilege"]),
    (("PHISHING", "SOCIAL ENGINEERING", "MISCONFIGURATION", "HUMAN ERROR"),
     "4.3.4", ["Spoofing", "Repudiation"]),
    (("BACKEND", "BACK-END", "SERVER", "CLOUD", "FLEET"),
     "4.3.1", ["Information Disclosure", "Elevation of Privilege"]),
    (("HARDCODED", "DEFAULT CREDENTIAL", "UNENCRYPTED", "NO SEGMENTATION"),
     "4.3.7", ["Information Disclosure"]),
]


@dataclass(frozen=True)
class RezultatClasificare:
    clauza_r155: str
    eticheta_clauza: str
    categorie_r155: str
    stride: List[str]
    regula_declansata: str
    incredere: str


def clasifica_text_amenintare(text: str) -> RezultatClasificare:
    """
    Clasifica un text liber de amenintare intr-o clauza R155 Annex 5 + STRIDE,
    prin potrivire DETERMINISTA de cuvinte-cheie.

    ATENTIE: aceasta NU este inferenta AI/LLM. Este o euristica transparenta.
    Daca niciun cuvant-cheie nu se potriveste, rezultatul este marcat explicit
    ca nedeterminat (incredere "Nedeterminat"), NU se forteaza o categorie
    implicita — acelasi principiu ca sentinela UNMAPPED din modules/osint.py.
    """
    text_upper = (text or "").upper()

    for cuvinte, clauza, stride in REGULI_EURISTICE:
        for cuvant in cuvinte:
            if cuvant in text_upper:
                return RezultatClasificare(
                    clauza_r155=clauza,
                    eticheta_clauza=R155_CLAUSE_LABELS[clauza],
                    categorie_r155=clauza_to_categorie_r155(clauza),
                    stride=list(stride),
                    regula_declansata=f"cuvant-cheie '{cuvant}'",
                    incredere="Scazut (euristica de cuvinte-cheie)",
                )

    return RezultatClasificare(
        clauza_r155="",
        eticheta_clauza="Nedeterminat",
        categorie_r155="UNMAPPED",
        stride=[],
        regula_declansata="niciun cuvant-cheie cunoscut",
        incredere="Nedeterminat",
    )


def render_stride_mapper_tab() -> None:
    """Tab Streamlit: matrice R155 la nivel de clauza + clasificator STRIDE."""
    import pandas as pd
    import plotly.express as px
    import streamlit as st

    st.header("Matrice R155 Annex 5 & clasificator STRIDE")
    st.warning(
        "**Acesta NU este un modul AI.** Clasificarea de mai jos este o "
        "euristica determinista de cuvinte-cheie, complet vizibila in cod "
        "(`modules/stride_mapper.py::REGULI_EURISTICE`). Nu exista niciun "
        "model/LLM in spate si nu se face niciun apel de retea."
    )

    st.subheader("CVE-uri reale, mapate pe clauze Annex 5")
    st.caption(
        "Spre deosebire de restul aplicatiei (feed OSINT sintetic), acestea "
        "sunt CVE-uri publicate real. Scorurile CVSS NU au fost confirmate la "
        "NVD, deci nu sunt afisate ca fapt."
    )
    randuri = [
        {
            "CVE": c.cve_id,
            "Componenta": c.componenta,
            "Clauza R155": R155_CLAUSE_LABELS[c.clauza_r155],
            "Categorie": c.clauza_r155 and clauza_to_categorie_r155(c.clauza_r155),
            "STRIDE": ", ".join(c.stride),
            "Status": c.status_verificare,
            "Sursa": c.sursa_verificare,
        }
        for c in CVE_REALE
    ]
    st.dataframe(pd.DataFrame(randuri), width="stretch", hide_index=True)

    distributie = pd.DataFrame(
        [{"Clauza": R155_CLAUSE_LABELS[c.clauza_r155]} for c in CVE_REALE]
    ).value_counts("Clauza").reset_index(name="Numar")
    st.plotly_chart(
        px.bar(distributie, x="Clauza", y="Numar",
               title="Distributie CVE pe clauze UN R155 Annex 5 (calculata din tabel)"),
        width="stretch",
    )

    st.subheader("Clasificator de text liber")
    text = st.text_area("Descriere de amenintare / text CVE:")
    if st.button("Clasifica (euristic)"):
        if not text.strip():
            st.warning("Introduceti o descriere.")
        else:
            rez = clasifica_text_amenintare(text)
            if rez.categorie_r155 == "UNMAPPED":
                st.error(
                    "Nedeterminat — niciun cuvant-cheie cunoscut nu s-a "
                    "potrivit. Nu se forteaza o categorie implicita."
                )
            else:
                st.success(f"Clauza R155: **{rez.eticheta_clauza}** ({rez.categorie_r155})")
                st.markdown(f"**STRIDE:** {', '.join(rez.stride)}")
                st.markdown(f"**Descrierea clauzei:** {descriere_clauza(rez.clauza_r155)}")
            st.caption(f"Regula declansata: {rez.regula_declansata} — incredere: {rez.incredere}")
