"""
modules/osint.py

Ingestie ILUSTRATIVA de date OSINT / vulnerabilitati, pentru un proiect POC
academic. Datele NU provin dintr-un feed real (NVD, CSI Linux sau altul) —
sunt generate local, sintetic, doar pentru a demonstra mecanismul de mapare
catre taxonomia UN R155 Annex 5 (modules/r155.py).

Reguli respectate (conform "Nu minti / Nu inventa"):
- ID-urile CVE de forma "CVE-2026-AUMO-XXX" sunt FICTIVE (format demonstrativ,
  nu corespund unor CVE reale, numerice, publicate).
- Campul "source" NU pretinde o provenienta reala dintr-un feed OSINT/NVD —
  este marcat explicit ca date sintetice POC.
- Nu se face niciun apel de retea real (fara requests/urllib/socket). Fisierul
  local `_data/osint_feed.json` este generat/citit direct de pe disc, pastrand
  invariantul "zero retea" validat la auditul JOB 2.

Campuri MITRE (technique_id/tactic/attack_domain), sesiunea 8 — JOB 3 extins:
- Doar identificatori MITRE VERIFICATI de Orchestrator sunt folositi (vezi
  `MITRE_TECHNIQUES_VERIFICATE` mai jos). Nu se inventeaza alte ID-uri.
- ATT&CK Enterprise (attack_domain="enterprise"): T1486, T1490, T1133, T1078,
  T1530, T1190, T1195 — verificate direct pe attack.mitre.org (sursa primara).
- MITRE ATLAS (attack_domain="atlas"): AML.T0051, AML.T0051.001 — confirmate
  DOAR prin surse secundare convergente (atlas.mitre.org nu a raspuns la
  fetch direct in verificarea Orchestrator-ului); recomandat control final
  pe atlas.mitre.org inainte de citare intr-o lucrare.
- Campul `confidence` este o ETICHETA CALITATIVA/MANUALA, ilustrativa, pusa de
  autorul acestui POC pentru increderea in maparea tehnica<->vulnerabilitate.
  NU este un scor calculat automat de niciun model/algoritm.
"""

import json
import os
import re
from typing import List

import pandas as pd

from modules.r155 import R155_CATEGORIES

COLOANE_OBLIGATORII = ["cve_id", "component", "threat_category", "cvss_score"]

# Sursa relabelata explicit ca sintetica (nu feed real) — vezi disclaimer de modul.
SURSA_SINTETICA = "Date sintetice POC (nu feed real)"

# Cele 9 identificatori MITRE VERIFICATI (vezi nota de modul). Orice alt ID
# MITRE folosit in feed in afara acestei liste este o incalcare a regulii
# "Nu inventa" si trebuie tratat ca eroare de validare.
MITRE_TECHNIQUES_VERIFICATE = {
    "T1486": {"tactic": "Impact", "attack_domain": "enterprise"},
    "T1490": {"tactic": "Impact", "attack_domain": "enterprise"},
    "T1133": {"tactic": "Persistence, Initial Access", "attack_domain": "enterprise"},
    "T1078": {
        "tactic": "Initial Access, Persistence, Privilege Escalation, Defense Evasion",
        "attack_domain": "enterprise",
    },
    "T1530": {"tactic": "Collection", "attack_domain": "enterprise"},
    "T1190": {"tactic": "Initial Access", "attack_domain": "enterprise"},
    "T1195": {"tactic": "Initial Access", "attack_domain": "enterprise"},
    "AML.T0051": {"tactic": "Initial Access (ATLAS)", "attack_domain": "atlas"},
    "AML.T0051.001": {"tactic": "Initial Access (ATLAS)", "attack_domain": "atlas"},
}

# Format valid pentru un identificator de tehnica MITRE:
# - ATT&CK Enterprise: T1234 sau T1234.001
# - MITRE ATLAS: AML.T1234 sau AML.T1234.001
REGEX_TEHNICA_ATTACK = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
REGEX_TEHNICA_ATLAS = re.compile(r"^AML\.T[0-9]{4}(\.[0-9]{3})?$")

# Mapare explicita: threat_category (text liber din feed) -> categorie R155.
# Aceasta este o lista EXPLICITA si INCHISA. O categorie care nu se
# potriveste exact cu una din cheile de mai jos NU mai este mapata implicit
# pe R155-C7 — este marcata cu sentinela UNMAPPED (vezi
# `map_threat_category_to_r155`), pentru a nu crea o trasabilitate falsa.
# R155-C7 este valid DOAR ca mapare explicita pentru "control de securitate
# insuficient" (a 7-a intrare de mai jos), nu ca fallback generic.
THREAT_CATEGORY_TO_R155 = {
    "Backend Servers": "R155-C1",
    "Vehicle Communication Channels": "R155-C2",
    "Updates": "R155-C3",
    "Unintended Human Actions": "R155-C4",
    "External Connectivity": "R155-C5",
    "Data/Software Manipulation": "R155-C6",
    "Insufficient Security Controls": "R155-C7",
}

# Sentinela literala pentru categorii care nu au corespondenta explicita.
# NU mai cade implicit pe R155-C7 (vezi CATEGORIE_FALLBACK, eliminat).
SENTINELA_NEMAPAT = "UNMAPPED"

_R155_IDS_VALIDE = {cat.id for cat in R155_CATEGORIES}


def map_threat_category_to_r155(threat_category: str) -> str:
    """
    Mapeaza un `threat_category` text liber din feed-ul OSINT la o categorie
    R155 (R155-C1...R155-C7). Daca nu exista o potrivire exacta in
    THREAT_CATEGORY_TO_R155, se returneaza literal sentinela "UNMAPPED"
    (NU R155-C7) — nu se mai forteaza o trasabilitate falsa catre categoria
    reziduala pentru orice categorie necunoscuta.
    """
    categorie = THREAT_CATEGORY_TO_R155.get(threat_category, SENTINELA_NEMAPAT)
    assert categorie == SENTINELA_NEMAPAT or categorie in _R155_IDS_VALIDE
    return categorie


def is_mapped_directly(threat_category: str) -> bool:
    """True daca `threat_category` are o corespondenta explicita in tabelul de mapare."""
    return threat_category in THREAT_CATEGORY_TO_R155


def _sample_osint_records() -> List[dict]:
    """
    Inregistrari OSINT ilustrative (seed), folosite doar daca fisierul local
    de feed nu exista inca. Toate CVE-urile sunt FICTIVE (format demonstrativ),
    iar sursa este marcata explicit ca sintetica.

    Campurile technique_id/tactic/attack_domain/mitigations/confidence sunt
    adaugate manual (sesiunea 8, JOB 3 extins), folosind DOAR identificatorii
    MITRE verificati (vezi `MITRE_TECHNIQUES_VERIFICATE`). `confidence` este
    o eticheta calitativa manuala/ilustrativa (Ridicat/Mediu/Scazut), NU un
    scor calculat automat.
    """
    return [
        {
            "cve_id": "CVE-2026-AUMO-001",
            "component": "IVS-Gateway-ECU",
            "threat_category": "Backend Servers",
            "cvss_score": 8.5,
            "description": "Vulnerabilitate simulata de executie de cod la distanta, neautentificata, in backend-ul de telematica.",
            "source": SURSA_SINTETICA,
            # RCE neautentificat pe un serviciu backend expus -> se potriveste
            # conceptual cu "Exploit Public-Facing Application" (T1190), mai
            # bine decat T1530 (care vizeaza colectarea de date din cloud,
            # nu executia de cod).
            "technique_id": "T1190",
            "tactic": "Initial Access",
            "attack_domain": "enterprise",
            "mitigations": "Patch-uri regulate ale serviciilor expuse + WAF si segmentare de retea pentru backend-ul de telematica",
            "confidence": "Mediu",
        },
        {
            "cve_id": "CVE-2026-AUMO-002",
            "component": "OTA-Update-Module",
            "threat_category": "Updates",
            "cvss_score": 7.8,
            "description": "Slabiciune simulata de verificare a semnaturii in cadrul actualizarii firmware over-the-air.",
            "source": SURSA_SINTETICA,
            # Potrivire directa: compromiterea lantului de update OTA este
            # exact scenariul descris de T1195 (Supply Chain Compromise).
            "technique_id": "T1195",
            "tactic": "Initial Access",
            "attack_domain": "enterprise",
            "mitigations": "Semnare criptografica obligatorie a firmware-ului + verificare integritate lant de aprovizionare software",
            "confidence": "Ridicat",
        },
        {
            "cve_id": "CVE-2026-AUMO-003",
            "component": "CAN-Gateway-Module",
            "threat_category": "Vehicle Communication Channels",
            "cvss_score": 6.9,
            "description": "Slabiciune simulata de filtrare a mesajelor la poarta de acces CAN, permitand injectare de mesaje pe magistrala interna.",
            "source": SURSA_SINTETICA,
            # Niciunul din cele 9 ID-uri MITRE verificate nu descrie specific
            # injectarea de mesaje pe o magistrala CAN interna de vehicul —
            # ATT&CK Enterprise nu acopera acest nivel OT/vehicul. Nu se
            # forteaza un ID nepotrivit; se lasa explicit null.
            "technique_id": None,
            "tactic": None,
            "attack_domain": None,
            "mitigations": "Segmentare a magistralei CAN + filtrare stricta a mesajelor la poarta de acces (gateway ECU)",
            "confidence": "Scazut",
        },
        {
            "cve_id": "CVE-2026-AUMO-004",
            "component": "Diagnostic-OBD-Port-Firmware",
            "threat_category": "External Connectivity",
            "cvss_score": 5.4,
            "description": "Slabiciune simulata de autentificare la portul de diagnoza (OBD), expusa la dispozitive aftermarket neautorizate.",
            "source": SURSA_SINTETICA,
            # Conectarea unui dispozitiv extern neautorizat la un canal de
            # acces este cel mai apropiat conceptual de T1133 (External
            # Remote Services), desi T1133 vizeaza tipic servicii IT/retea,
            # nu portul OBD fizic — de aici increderea "Mediu".
            "technique_id": "T1133",
            "tactic": "Initial Access",
            "attack_domain": "enterprise",
            "mitigations": "Autentificare puternica la portul de diagnoza (OBD) + monitorizare a conexiunilor neautorizate",
            "confidence": "Mediu",
        },
        {
            "cve_id": "CVE-2026-AUMO-005",
            "component": "Backup-Infrastructure",
            "threat_category": "Backend Servers",
            "cvss_score": 9.1,
            "description": (
                "Scenariu ilustrativ: criptarea ransomware a datelor de pe "
                "infrastructura de backup, corelat cu scenariul FAIR "
                "'Ransomware tip Continental 2022' (modules/scenarios.py::"
                "scenario_ransomware_continental_style)."
            ),
            "source": SURSA_SINTETICA,
            "technique_id": "T1486",
            "tactic": "Impact",
            "attack_domain": "enterprise",
            "mitigations": "Backup-uri imutabile/offline (air-gapped) + segmentare de retea pentru infrastructura de backup",
            "confidence": "Ridicat",
        },
        {
            "cve_id": "CVE-2026-AUMO-006",
            "component": "Backup-Infrastructure",
            "threat_category": "Backend Servers",
            "cvss_score": 8.7,
            "description": (
                "Scenariu ilustrativ: stergerea/dezactivarea mecanismelor de "
                "recuperare (shadow copies, joburi de backup) pentru a "
                "impiedica restaurarea dupa atacul ransomware, in acelasi "
                "scenariu FAIR ca mai sus."
            ),
            "source": SURSA_SINTETICA,
            "technique_id": "T1490",
            "tactic": "Impact",
            "attack_domain": "enterprise",
            "mitigations": "Protejarea backup-urilor impotriva stergerii (storage WORM/immutable) + testare periodica a restaurarii",
            "confidence": "Ridicat",
        },
        {
            "cve_id": "CVE-2026-AUMO-007",
            "component": "Cisco-VPN-Gateway",
            "threat_category": "External Connectivity",
            "cvss_score": 7.5,
            "description": "Scenariu ilustrativ de acces neautorizat prin gateway-ul VPN Cisco expus extern.",
            "source": SURSA_SINTETICA,
            "technique_id": "T1133",
            "tactic": "Initial Access",
            "attack_domain": "enterprise",
            "mitigations": "Segmentare retea + autentificare multi-factor pe VPN, limitare acces la retelele critice",
            "confidence": "Ridicat",
        },
        {
            "cve_id": "CVE-2026-AUMO-008",
            "component": "MFA-Bypass-Mechanism",
            "threat_category": "Unintended Human Actions",
            "cvss_score": 8.0,
            "description": (
                "Scenariu ilustrativ de ocolire MFA (tip 'MFA fatigue'/"
                "inginerie sociala) folosind conturi valide compromise."
            ),
            "source": SURSA_SINTETICA,
            "technique_id": "T1078",
            "tactic": "Initial Access",
            "attack_domain": "enterprise",
            "mitigations": "MFA rezistent la phishing (ex. FIDO2) + monitorizare a comportamentului anormal de autentificare",
            "confidence": "Mediu",
        },
        {
            "cve_id": "CVE-2026-AUMO-009",
            "component": "Databricks-Workspace",
            "threat_category": "Backend Servers",
            "cvss_score": 8.2,
            "description": (
                "Scenariu ilustrativ de exfiltrare a datelor dintr-un "
                "workspace Databricks/UC Functions expus, posibil prin "
                "exploatarea unei aplicatii publice conectate (vezi si T1190)."
            ),
            "source": SURSA_SINTETICA,
            "technique_id": "T1530",
            "tactic": "Collection",
            "attack_domain": "enterprise",
            "mitigations": "Control de acces granular pe UC Functions + monitorizare a accesului neobisnuit la date din cloud",
            "confidence": "Mediu",
        },
        {
            "cve_id": "CVE-2026-AUMO-010",
            "component": "MCP-Server-On-Premise",
            "threat_category": "AI Agent Over-Privileged Access",
            "cvss_score": 7.9,
            "description": (
                "Scenariu ilustrativ de prompt injection DIRECT asupra unui "
                "agent AI cu acces la MCP Server On-Premise, determinand "
                "actiuni neautorizate."
            ),
            "source": SURSA_SINTETICA,
            # ATLAS — verificat doar din surse secundare convergente (vezi
            # nota de modul); recomandat control final pe atlas.mitre.org.
            "technique_id": "AML.T0051",
            "tactic": "Initial Access (ATLAS)",
            "attack_domain": "atlas",
            "mitigations": "Filtrare/validare stricta a input-ului catre agentii AI + principiul privilegiului minim pentru actiunile agentului",
            "confidence": "Mediu",
        },
        {
            "cve_id": "CVE-2026-AUMO-011",
            "component": "MCP-Server-On-Premise",
            "threat_category": "AI Agent Over-Privileged Access",
            "cvss_score": 7.6,
            "description": (
                "Scenariu ilustrativ de prompt injection INDIRECT (continut "
                "extern necontrolat — vezi modules/scenarios.py::"
                "ipi_mapping_table) care determina agentul AI conectat la "
                "MCP Server On-Premise sa execute actiuni neautorizate."
            ),
            "source": SURSA_SINTETICA,
            "technique_id": "AML.T0051.001",
            "tactic": "Initial Access (ATLAS)",
            "attack_domain": "atlas",
            "mitigations": "Sanitizare a continutului extern indexat de agenti (email/SharePoint/Databricks/Git) + segregare stricta a privilegiilor agentului",
            "confidence": "Mediu",
        },
    ]


def ingest_osint_feed(file_path: str = "_data/osint_feed.json") -> pd.DataFrame:
    """
    Ingera feed-ul OSINT local (JSON). Daca fisierul nu exista, genereaza un
    seed ILUSTRATIV (vezi `_sample_osint_records`) si il scrie pe disc, apoi
    il citeste. Nu se face niciun apel de retea real.
    """
    if not os.path.exists(file_path):
        sample_data = _sample_osint_records()
        director = os.path.dirname(file_path)
        if director:
            os.makedirs(director, exist_ok=True)
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(sample_data, f, indent=4, ensure_ascii=False)

    with open(file_path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)

    df_osint = pd.DataFrame(raw_data)
    erori = validate_osint_structure(df_osint)
    if erori:
        raise ValueError(
            "Feed-ul OSINT nu respecta structura minima obligatorie: " + "; ".join(erori)
        )
    return df_osint


def validate_osint_structure(df: pd.DataFrame) -> List[str]:
    """
    Verifica structura minima a feed-ului OSINT (coloane obligatorii) si
    returneaza o lista de erori (goala daca e valid). Nu ridica exceptie
    pentru probleme de continut — doar pentru structura lipsa, similar cu
    `modules/assets.py::validate_inventory`.
    """
    erori = []
    for col in COLOANE_OBLIGATORII:
        if col not in df.columns:
            erori.append(f"Campul obligatoriu lipseste din feed-ul OSINT: '{col}'")
    return erori


def with_r155_mapping(df: pd.DataFrame) -> pd.DataFrame:
    """
    Adauga la DataFrame-ul OSINT coloanele:
    - 'categorie_r155': categoria R155 mapata din 'threat_category', sau
      literalmente "UNMAPPED" daca nu exista o corespondenta explicita
      (nu se mai forteaza R155-C7 ca fallback implicit);
    - 'mapare_directa': True daca 'threat_category' are corespondenta explicita
      in THREAT_CATEGORY_TO_R155, False daca rezultatul este "UNMAPPED".
    """
    df_rezultat = df.copy()
    df_rezultat["categorie_r155"] = df_rezultat["threat_category"].apply(map_threat_category_to_r155)
    df_rezultat["mapare_directa"] = df_rezultat["threat_category"].apply(is_mapped_directly)
    return df_rezultat


def _valideaza_cvss(df: pd.DataFrame) -> List[str]:
    """Verifica ca 'cvss_score' e numeric si in intervalul [0.0, 10.0] inclusiv."""
    erori: List[str] = []
    if "cvss_score" not in df.columns:
        return erori
    for idx, valoare in df["cvss_score"].items():
        cve_id = df.at[idx, "cve_id"] if "cve_id" in df.columns else f"index {idx}"
        try:
            valoare_numerica = float(valoare)
        except (TypeError, ValueError):
            erori.append(
                f"cvss_score nenumeric pentru '{cve_id}': {valoare!r}"
            )
            continue
        if not (0.0 <= valoare_numerica <= 10.0):
            erori.append(
                f"cvss_score in afara intervalului [0.0, 10.0] pentru '{cve_id}': {valoare_numerica}"
            )
    return erori


def _valideaza_cve_duplicate(df: pd.DataFrame) -> List[str]:
    """Detecteaza ID-uri 'cve_id' duplicate in feed."""
    if "cve_id" not in df.columns:
        return []
    duplicate = df["cve_id"][df["cve_id"].duplicated(keep=False)].unique().tolist()
    if duplicate:
        return [f"ID-uri cve_id duplicate detectate in feed: {sorted(duplicate)}"]
    return []


def _valideaza_format_technique_id(df: pd.DataFrame) -> List[str]:
    """
    Verifica, pentru fiecare inregistrare cu technique_id non-null, ca acesta
    respecta unul din formatele valide:
    - ATT&CK Enterprise: ^T[0-9]{4}(\\.[0-9]{3})?$
    - MITRE ATLAS:       ^AML\\.T[0-9]{4}(\\.[0-9]{3})?$
    """
    erori: List[str] = []
    if "technique_id" not in df.columns:
        return erori
    for idx, valoare in df["technique_id"].items():
        if valoare is None or (isinstance(valoare, float) and pd.isna(valoare)):
            continue
        cve_id = df.at[idx, "cve_id"] if "cve_id" in df.columns else f"index {idx}"
        if not (REGEX_TEHNICA_ATTACK.match(str(valoare)) or REGEX_TEHNICA_ATLAS.match(str(valoare))):
            erori.append(
                f"technique_id cu format invalid pentru '{cve_id}': {valoare!r} "
                "(asteptat T#### / T####.### sau AML.T#### / AML.T####.###)"
            )
    return erori


def validate_osint_feed_rules(df: pd.DataFrame) -> List[str]:
    """
    Validare EXTINSA de continut a feed-ului OSINT (sesiunea 8, JOB 3 extins),
    complementara lui `validate_osint_structure` (care verifica doar coloanele
    obligatorii). Returneaza o lista de erori (goala daca totul e valid):
    - 'cvss_score' trebuie sa fie numeric si in [0.0, 10.0];
    - 'cve_id' nu trebuie sa aiba duplicate in feed;
    - 'technique_id' (daca nu e null) trebuie sa respecte formatul ATT&CK sau
      ATLAS valid.
    """
    erori: List[str] = []
    erori.extend(_valideaza_cvss(df))
    erori.extend(_valideaza_cve_duplicate(df))
    erori.extend(_valideaza_format_technique_id(df))
    return erori
