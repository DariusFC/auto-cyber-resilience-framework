"""
Threat model verificabil pentru backend, aplicatii AI si risc post-quantum.

Scopul este sa explice trei familii de risc fara a le confunda:

1. SQL injection este o slabiciune software actuala (CAPEC-66 / CWE-89).
2. Prompt injection vizeaza aplicatii LLM/agentice si are tehnici MITRE
   ATLAS distincte pentru injectie directa si indirecta.
3. Riscul cuantic analizat aici este riscul criptografic strategic:
   algoritmi public-key vulnerabili si "harvest now, decrypt later". Nu este
   o forma de prompt injection si nu se afirma existenta curenta a unui
   computer cuantic capabil sa sparga criptografia operationala.

IMPORTANT:
- scenariile descriu clase de atac reale, documentate;
- acest POC NU demonstreaza ca Aumovio are o vulnerabilitate exploatabila;
- nu sunt inventate probabilitati, scoruri CVSS sau pierderi financiare;
- o mapare R155 fara corespondent direct ramane literal `UNMAPPED`;
- modulul este static si nu face apeluri de retea la rulare.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple


STATUS_VERIFIED = "VERIFIED"
STATUS_INFERRED = "INFERRED"
STATUS_UNMAPPED = "UNMAPPED"

STATUSURI_DOVEZI = {STATUS_VERIFIED, STATUS_INFERRED}
STATUSURI_R155 = {STATUS_VERIFIED, STATUS_INFERRED, STATUS_UNMAPPED}
R155_PERMISE = {f"R155-C{i}" for i in range(1, 8)} | {STATUS_UNMAPPED}

SURSE_OFICIALE: Dict[str, str] = {
    "CAPEC-66": "https://capec.mitre.org/data/definitions/66.html",
    "CWE-89": "https://cwe.mitre.org/data/definitions/89.html",
    "AML.T0051.000": (
        "https://github.com/mitre-atlas/atlas-data/blob/main/"
        "dist/ATLAS-latest.yaml"
    ),
    "AML.T0051.001": (
        "https://github.com/mitre-atlas/atlas-data/blob/main/"
        "dist/ATLAS-latest.yaml"
    ),
    "OWASP-LLM-PI": (
        "https://cheatsheetseries.owasp.org/cheatsheets/"
        "LLM_Prompt_Injection_Prevention_Cheat_Sheet.html"
    ),
    "OWASP-SQLI": (
        "https://cheatsheetseries.owasp.org/cheatsheets/"
        "SQL_Injection_Prevention_Cheat_Sheet.html"
    ),
    "NIST-PQC": (
        "https://www.nist.gov/cybersecurity-and-privacy/"
        "what-post-quantum-cryptography"
    ),
    "NIST-PQC-MIGRATION": (
        "https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc"
    ),
}

ID_TAXONOMICE_VERIFICATE = {
    "CAPEC-66",
    "CWE-89",
    "AML.T0051.000",
    "AML.T0051.001",
}


@dataclass(frozen=True)
class ScenariuThreatModel:
    id_scenariu: str
    nume: str
    orizont: str
    descriere: str
    active_vizate: Tuple[str, ...]
    conditii_necesare: Tuple[str, ...]
    stride: Tuple[str, ...]
    categorie_r155: str
    statut_mapare_r155: str
    id_uri_taxonomice: Tuple[str, ...]
    statut_dovezi: str
    aplicabilitate: str
    impact_potential: Tuple[str, ...]
    controale: Tuple[str, ...]
    surse: Tuple[str, ...]


SCENARII: Tuple[ScenariuThreatModel, ...] = (
    ScenariuThreatModel(
        id_scenariu="TM-SQL-01",
        nume="SQL injection intr-un serviciu back-end",
        orizont="Actual",
        descriere=(
            "Date controlate de atacator modifica structura unei interogari SQL "
            "construite nesigur. Clasa de atac este reala; existenta ei intr-un "
            "sistem Aumovio trebuie demonstrata prin review si testare autorizata."
        ),
        active_vizate=("API / portal web", "baza de date", "identitati si date operationale"),
        conditii_necesare=(
            "input extern ajunge intr-o interogare SQL",
            "interogare dinamica fara parametrizare corecta",
        ),
        stride=("Tampering", "Information Disclosure", "Elevation of Privilege"),
        categorie_r155="R155-C1",
        statut_mapare_r155=STATUS_INFERRED,
        id_uri_taxonomice=("CAPEC-66", "CWE-89"),
        statut_dovezi=STATUS_VERIFIED,
        aplicabilitate=(
            "CONDITIONATA: POC-ul nu scaneaza si nu demonstreaza o "
            "vulnerabilitate SQL in infrastructura Aumovio."
        ),
        impact_potential=(
            "citire sau modificare neautorizata a datelor",
            "ocolirea controalelor aplicatiei",
            "posibila executie de comenzi, dependenta de platforma si privilegii",
        ),
        controale=(
            "interogari parametrizate / API-uri sigure",
            "cont DB cu privilegii minime",
            "validare de input si tratarea sigura a erorilor",
            "SAST/DAST si testare autorizata in CI/CD",
        ),
        surse=("CAPEC-66", "CWE-89", "OWASP-SQLI"),
    ),
    ScenariuThreatModel(
        id_scenariu="TM-AI-01",
        nume="Injectie directa de prompt intr-o aplicatie LLM",
        orizont="Actual pentru sisteme LLM expuse la input necontrolat",
        descriere=(
            "Atacatorul introduce instructiuni direct in conversatia sau campul "
            "procesat de model pentru a devia comportamentul planificat."
        ),
        active_vizate=("aplicatie LLM", "system prompt", "instrumente/API accesibile agentului"),
        conditii_necesare=(
            "modelul proceseaza input necontrolat",
            "controalele de autorizare se bazeaza necorespunzator pe output-ul modelului",
        ),
        stride=("Tampering", "Information Disclosure", "Elevation of Privilege"),
        categorie_r155=STATUS_UNMAPPED,
        statut_mapare_r155=STATUS_UNMAPPED,
        id_uri_taxonomice=("AML.T0051.000",),
        statut_dovezi=STATUS_VERIFIED,
        aplicabilitate=(
            "CONDITIONATA: relevanta numai daca exista aplicatii LLM/agentice; "
            "POC-ul nu afirma existenta unei brese Aumovio."
        ),
        impact_potential=(
            "ocolirea intentiei aplicatiei",
            "expunere de date sau configuratii",
            "actiuni neautorizate daca agentul are instrumente privilegiate",
        ),
        controale=(
            "separarea instructiunilor de datele necontrolate",
            "autorizare determinista pentru fiecare actiune",
            "least privilege si confirmare umana pentru actiuni cu impact",
            "validare input/output si monitorizare",
        ),
        surse=("AML.T0051.000", "OWASP-LLM-PI"),
    ),
    ScenariuThreatModel(
        id_scenariu="TM-AI-02",
        nume="Injectie indirecta de prompt din continut extern",
        orizont="Actual pentru RAG/agenti care citesc continut extern",
        descriere=(
            "Instructiuni ostile sunt ascunse intr-un document, e-mail, pagina, "
            "ticket, cod sau continut RAG pe care agentul il trateaza ca input."
        ),
        active_vizate=("RAG / vector store", "e-mail si documente", "agent cu tool access"),
        conditii_necesare=(
            "agentul ingereaza continut controlabil de atacator",
            "continutul nefiabil poate influenta o decizie sau un apel de instrument",
        ),
        stride=("Tampering", "Information Disclosure", "Elevation of Privilege"),
        categorie_r155=STATUS_UNMAPPED,
        statut_mapare_r155=STATUS_UNMAPPED,
        id_uri_taxonomice=("AML.T0051.001",),
        statut_dovezi=STATUS_VERIFIED,
        aplicabilitate=(
            "CONDITIONATA: necesita un flux real de continut extern catre un "
            "LLM/agent; aceasta arhitectura trebuie inventariata."
        ),
        impact_potential=(
            "contaminarea contextului sau memoriei agentului",
            "exfiltrare prin apeluri aparent legitime",
            "actiuni neautorizate prin instrumente conectate",
        ),
        controale=(
            "continut extern tratat permanent ca nefiabil",
            "izolarea agentului care citeste continut de agentul care executa",
            "allowlist de instrumente si validare de parametri",
            "human-in-the-loop pentru actiuni sensibile",
        ),
        surse=("AML.T0051.001", "OWASP-LLM-PI"),
    ),
    ScenariuThreatModel(
        id_scenariu="TM-CHAIN-01",
        nume="Lant SQL injection -> continut stocat -> injectie indirecta de prompt",
        orizont="Actual, dar dependent de arhitectura",
        descriere=(
            "Scenariu compus: un atacator modifica prin SQL injection continut "
            "care este ulterior recuperat de un RAG/agent, iar continutul devine "
            "injectie indirecta de prompt. Combinatia este o inferenta de threat "
            "model, nu o tehnica MITRE unica si nu o bresa demonstrata."
        ),
        active_vizate=("aplicatie web", "baza de date / vector store", "agent LLM si tool-uri"),
        conditii_necesare=(
            "SQL injection cu drept de scriere sau o alta cale de contaminare",
            "continutul stocat este ingerat de agent fara o frontiera de incredere",
            "agentul poate produce efecte cu privilegii",
        ),
        stride=("Tampering", "Information Disclosure", "Elevation of Privilege"),
        categorie_r155=STATUS_UNMAPPED,
        statut_mapare_r155=STATUS_UNMAPPED,
        id_uri_taxonomice=("CAPEC-66", "CWE-89", "AML.T0051.001"),
        statut_dovezi=STATUS_INFERRED,
        aplicabilitate=(
            "DE VERIFICAT ARHITECTURAL: necesita simultan componentele si "
            "traseul de date descris; POC-ul nu confirma acest lant la Aumovio."
        ),
        impact_potential=(
            "persistenta continutului ostil",
            "traversarea frontierei dintre date si instructiuni",
            "abuzul privilegiilor agentului",
        ),
        controale=(
            "toate controalele SQL injection",
            "provenienta si integritatea continutului RAG",
            "separare intre read/decision/execute",
            "autorizare independenta de model si audit al tool calls",
        ),
        surse=("CAPEC-66", "CWE-89", "AML.T0051.001", "OWASP-LLM-PI"),
    ),
    ScenariuThreatModel(
        id_scenariu="TM-PQC-01",
        nume="Harvest now, decrypt later si dependente de criptografie public-key",
        orizont="Strategic / emergent",
        descriere=(
            "Un adversar poate colecta astazi date criptate cu valoare pe termen "
            "lung pentru a incerca decriptarea lor in viitor. NIST afirma ca "
            "momentul aparitiei calculatoarelor cuantice criptografic relevante "
            "este incert; riscul justifica inventar criptografic si plan de migrare."
        ),
        active_vizate=(
            "date cu confidentialitate pe termen lung",
            "PKI, certificate si semnaturi",
            "ECU/OTA si lanturi de furnizare cu cicluri lungi de viata",
        ),
        conditii_necesare=(
            "dependenta de algoritmi public-key vulnerabili la un viitor CRQC",
            "datele sau autenticitatea raman valoroase in orizontul de migrare",
        ),
        stride=("Information Disclosure", "Spoofing", "Tampering"),
        categorie_r155=STATUS_UNMAPPED,
        statut_mapare_r155=STATUS_UNMAPPED,
        id_uri_taxonomice=(),
        statut_dovezi=STATUS_VERIFIED,
        aplicabilitate=(
            "DE EVALUAT PRIN INVENTAR CRIPTOGRAFIC: nu se poate estima expunerea "
            "Aumovio fara algoritmi, protocoale, furnizori si durate de retentie."
        ),
        impact_potential=(
            "confidentialitate pierduta retrospectiv pentru date colectate",
            "necesitatea migrarii PKI/protocoalelor si a actualizarii produselor",
            "risc de autenticitate pe termen lung pentru semnaturi si update-uri",
        ),
        controale=(
            "inventar al algoritmilor, cheilor, certificatelor si protocoalelor",
            "clasificarea datelor dupa durata de confidentialitate",
            "crypto-agility si roadmap de migrare",
            "testarea interoperabilitatii cu standardele PQC NIST",
        ),
        surse=("NIST-PQC", "NIST-PQC-MIGRATION"),
    ),
)


def valideaza_scenarii(
    scenarii: Tuple[ScenariuThreatModel, ...] = SCENARII,
) -> List[str]:
    """Valideaza semantic allowlist-urile si trasabilitatea threat model-ului."""
    erori: List[str] = []
    id_uri = [s.id_scenariu for s in scenarii]
    if len(id_uri) != len(set(id_uri)):
        erori.append("ID-uri de scenariu duplicate")

    for scenariu in scenarii:
        if scenariu.statut_dovezi not in STATUSURI_DOVEZI:
            erori.append(f"{scenariu.id_scenariu}: statut dovezi invalid")
        if scenariu.statut_mapare_r155 not in STATUSURI_R155:
            erori.append(f"{scenariu.id_scenariu}: statut R155 invalid")
        if scenariu.categorie_r155 not in R155_PERMISE:
            erori.append(f"{scenariu.id_scenariu}: categorie R155 invalida")
        if (
            scenariu.categorie_r155 == STATUS_UNMAPPED
            and scenariu.statut_mapare_r155 != STATUS_UNMAPPED
        ):
            erori.append(f"{scenariu.id_scenariu}: UNMAPPED trebuie declarat explicit")
        for id_taxonomie in scenariu.id_uri_taxonomice:
            if id_taxonomie not in ID_TAXONOMICE_VERIFICATE:
                erori.append(
                    f"{scenariu.id_scenariu}: ID taxonomic neverificat {id_taxonomie}"
                )
        for sursa in scenariu.surse:
            if sursa not in SURSE_OFICIALE:
                erori.append(f"{scenariu.id_scenariu}: sursa necunoscuta {sursa}")
    return erori


def randuri_tabel() -> List[Dict[str, str]]:
    """Date tabulare derivate direct din scenariile validate."""
    return [
        {
            "ID": s.id_scenariu,
            "Scenariu": s.nume,
            "Orizont": s.orizont,
            "Dovezi": s.statut_dovezi,
            "R155": s.categorie_r155,
            "Statut R155": s.statut_mapare_r155,
            "Taxonomii": ", ".join(s.id_uri_taxonomice) or "N/A (fara ID fortat)",
            "Aplicabilitate Aumovio": s.aplicabilitate,
        }
        for s in SCENARII
    ]


def genereaza_raport_markdown() -> str:
    """Genereaza raportul threat model fara scoruri sau afirmatii inventate."""
    linii = [
        "# Analiza de risc si threat model — Aumovio POC",
        "",
        (
            "> Date si scenarii ilustrative. Clasele de atac sunt documentate, "
            "dar acest POC nu demonstreaza ca Aumovio este vulnerabila si nu "
            "constituie test de penetrare, audit de produs sau certificare."
        ),
        "",
        "## Regula de interpretare",
        "",
        (
            "SQL injection, prompt injection si riscul post-quantum sunt "
            "familii diferite. Nu sunt publicate probabilitati, CVSS sau "
            "pierderi Aumovio fara masuratori si inventar real."
        ),
        "",
    ]
    for s in SCENARII:
        linii.extend(
            [
                f"## {s.id_scenariu} — {s.nume}",
                "",
                f"- Orizont: {s.orizont}",
                f"- Statut dovezi: {s.statut_dovezi}",
                f"- R155: {s.categorie_r155} ({s.statut_mapare_r155})",
                (
                    "- Taxonomii: "
                    + (", ".join(s.id_uri_taxonomice) or "N/A — niciun ID fortat")
                ),
                f"- Aplicabilitate: {s.aplicabilitate}",
                f"- Descriere: {s.descriere}",
                "- Impact potential:",
                *[f"  - {impact}" for impact in s.impact_potential],
                "- Controale:",
                *[f"  - {control}" for control in s.controale],
                "- Surse:",
                *[f"  - {SURSE_OFICIALE[sursa]}" for sursa in s.surse],
                "",
            ]
        )
    return "\n".join(linii)


def render_threat_model_tab() -> None:
    """Randeaza threat model-ul si raportul descarcabil in Streamlit."""
    import pandas as pd
    import streamlit as st

    st.header("Threat Modeling — SQL, AI Prompt Injection si risc post-quantum")
    st.error(
        "Nu interpretati scenariile ca dovada ca Aumovio a fost compromisa sau "
        "este vulnerabila. POC-ul documenteaza clase de risc si controale; "
        "aplicabilitatea necesita inventar, arhitectura si testare autorizata."
    )
    st.info(
        "SQL injection si prompt injection sunt riscuri actuale in sistemele "
        "care indeplinesc preconditiile descrise. Riscul cuantic este tratat "
        "separat ca risc criptografic strategic/emergent, cu termen incert."
    )

    erori = valideaza_scenarii()
    if erori:
        st.error("Threat model invalid; publicarea este blocata.")
        for eroare in erori:
            st.write(f"- {eroare}")
        return

    randuri = randuri_tabel()
    col1, col2, col3 = st.columns(3)
    col1.metric("Scenarii documentate", len(randuri))
    col2.metric(
        "Modele de atac VERIFIED",
        sum(1 for s in SCENARII if s.statut_dovezi == STATUS_VERIFIED),
    )
    col3.metric(
        "Mapari R155 UNMAPPED",
        sum(1 for s in SCENARII if s.statut_mapare_r155 == STATUS_UNMAPPED),
    )
    st.dataframe(pd.DataFrame(randuri), width="stretch", hide_index=True)

    scenariu_selectat = st.selectbox(
        "Detaliu scenariu",
        options=SCENARII,
        format_func=lambda s: f"{s.id_scenariu} — {s.nume}",
    )
    st.markdown(f"**Descriere:** {scenariu_selectat.descriere}")
    st.markdown(f"**Aplicabilitate:** {scenariu_selectat.aplicabilitate}")
    st.markdown("**Conditii necesare:**")
    for conditie in scenariu_selectat.conditii_necesare:
        st.write(f"- {conditie}")
    st.markdown("**Controale recomandate:**")
    for control in scenariu_selectat.controale:
        st.write(f"- {control}")

    with st.expander("Surse oficiale si trasabilitate"):
        for sursa in scenariu_selectat.surse:
            st.markdown(f"- [{sursa}]({SURSE_OFICIALE[sursa]})")

    st.download_button(
        "Descarca raportul threat model (.md)",
        data=genereaza_raport_markdown().encode("utf-8"),
        file_name="Aumovio_Threat_Model_POC.md",
        mime="text/markdown",
        width="stretch",
    )
