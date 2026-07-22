"""
modules/attack_mapping.py

Tabel STATIC ilustrativ de corelare intre cele 7 categorii de amenintari
UN R155 Annex 5 (ID-uri R155-C1..C7 din modules/r155.py) si straturile de
amenintare relevante:
    - CAPEC (attack pattern reprezentativ)   — ruta peer-reviewed pentru R155;
    - CWE   (slabiciune software reprezentativa);
    - Auto-ISAC Automotive Threat Matrix (ATM) — tactica reprezentativa;
    - MITRE ATT&CK for ICS — tehnica reprezentativa, DOAR unde exista relevanta
      OT/productie (ex. scenariul ransomware pe infrastructura de productie).

Scopul este trasabilitatea calitativa intre taxonomia R155 si taxonomiile
publice de attack pattern / weakness / adversary TTP, ca suport de discutie
academica in acest POC.

SURSE (verificate de coordonator, citate pentru context — NU accesate prin
retea din aceasta aplicatie):
    - Auto-ISAC Automotive Threat Matrix (ATM): 13 tactici / ~80 tehnici,
      analog structurii MITRE ATT&CK, construita pe atacuri auto reale
      validate si cercetare peer-reviewed.
      Ref: blockharbor.io/blog/an-introduction-into-the-automotive-threat-matrix
    - ACM Transactions on Privacy and Security (2024), DOI 10.1145/3644075 —
      mapare R155 (31 de amenintari) <-> CAPEC <-> CWE.
    - MITRE ATT&CK "core" NU are o matrice automotive dedicata; pentru
      componenta OT/productie se folosesc matricele ICS + Enterprise.

DISCLAIMER (rigoare academica):
    Acest tabel este ILUSTRATIV. Este construit pe structura publica generala
    CAPEC / CWE / Auto-ISAC ATM si NU reproduce mapările proprietare/paywalled
    din articolul ACM (care nu a fost accesat full-text — raspuns HTTP 403).
    ID-urile CAPEC / CWE / ATT&CK for ICS folosite mai jos sunt EXEMPLE
    REPREZENTATIVE alese pentru demonstratie academica; ele trebuie verificate
    fata de sursele oficiale (capec.mitre.org, cwe.mitre.org, attack.mitre.org,
    Auto-ISAC ATM) inainte de orice utilizare reala. Tabelul nu contine scoruri
    sau cifre — este strict o mapare taxonomica calitativa.

CORECTII SEMANTICE (Sesiunea 9 — JOB 4), re-verificate individual pe surse
oficiale dupa un audit extern care a semnalat 3 perechi CAPEC<->CWE gresite
si o tactica ATM inexistenta:
    - CAPEC-98 (Phishing): mapare oficiala CWE-451 (User Interface (UI)
      Misrepresentation of Critical Information) — confirmat capec.mitre.org.
      Anterior gresit ca CWE-200 (Exposure of Sensitive Information), corectat.
    - CAPEC-390 (Bypassing Physical Security): pagina capec.mitre.org
      declara explicit ABSENTA oricarei mapari CWE oficiale (nu doar o
      mapare diferita de CWE-306). Corectat la NU_SE_APLICA, cu nota
      explicita — nu se inventeaza un CWE inlocuitor.
    - CAPEC-97 (Cryptanalysis): mapari oficiale posibile CWE-327, CWE-1204,
      CWE-1240, CWE-1241, CWE-1279 (confirmat capec.mitre.org). Anterior
      gresit ca CWE-320 (Key Management Errors, care NU e in lista oficiala),
      corectat la CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)
      — cea mai potrivita dintre cele 5 pentru "cryptanalysis" (atac asupra
      unui algoritm/protocol criptografic slab, nu strict eroare de
      gestionare a cheilor).
    - Tactica Auto-ISAC ATM "Manipulation": NU exista ca denumire oficiala in
      ATM. Lista celor 13 tactici oficiale (confirmata printr-o sursa
      secundara convergenta cu whitepaper-ul oficial Auto-ISAC din februarie
      2025, "The Automotive Threat Matrix (ATM)": Manipulate Environment,
      Initial Access, Execution, Persistence, Privilege Escalation, Defense
      Evasion, Credential Access, Discovery, Lateral Movement, Collection,
      Command and Control, Exfiltration, Affect Vehicle Function.
      Sursa primara (atm.automotiveisac.com) este randata JS si nu a putut fi
      extrasa integral prin WebFetch; whitepaper-ul oficial PDF confirma doar
      existenta si structura ATT&CK-like a celor 13 tactici, fara sa listeze
      numele lor explicit langa descriere — lista de mai sus e confirmata
      via sursa secundara (blockharbor.io), NU direct din PDF-ul Auto-ISAC.
      Nivel de incredere: MEDIU (sursa secundara, nu primara-randata-complet).
      R155-C2 (interceptare/spoofing canale de comunicatie vehicul) ->
      "Manipulate Environment" (ATM-TA0001, prima tactica din matrice —
      acopera manipularea semnalelor/canalelor externe, ex. spoofing GPS/V2X).
      R155-C6 (manipulare date/cod, impact asupra controlului OT) ->
      "Affect Vehicle Function" (ultima tactica, echivalentul de "Impact"
      din ATT&CK Enterprise/ICS, adaptat la vehicul).
"""

from dataclasses import dataclass
import re
from typing import Iterable, List

from modules import r155

# Marcaj folosit acolo unde stratul nu are o corespondenta relevanta
# (ex. ATT&CK for ICS pentru categorii fara componenta OT/productie).
NU_SE_APLICA = "-"

STATUS_VERIFIED = "VERIFIED"
STATUS_UNVERIFIED = "UNVERIFIED"
STATUS_INFERRED = "INFERRED"
STATUSURI_SEMANTICE = {STATUS_VERIFIED, STATUS_UNVERIFIED, STATUS_INFERRED}

# Vocabular inchis Auto-ISAC ATM. O denumire aproximativa nu este acceptata.
ATM_TACTICI_PERMISE = {
    "Manipulate Environment", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration",
    "Affect Vehicle Function",
}

# Relatii directe publicate de CAPEC in sectiunea Related Weaknesses.
RELATII_CAPEC_CWE_VERIFICATE = {
    ("CAPEC-122", "CWE-269"),
    ("CAPEC-94", "CWE-300"),
    ("CAPEC-186", "CWE-494"),
    ("CAPEC-98", "CWE-451"),
    ("CAPEC-242", "CWE-94"),
    ("CAPEC-97", "CWE-327"),
}

_REGEX_CAPEC = re.compile(r"\bCAPEC-[0-9]+\b")
_REGEX_CWE = re.compile(r"\bCWE-[0-9]+\b")


@dataclass(frozen=True)
class AttackMapping:
    id_r155: str
    capec: str
    cwe: str
    atm_tactic: str
    attack_ics: str
    capec_cwe_status: str
    capec_cwe_source: str
    nota: str


# Mapare ilustrativa, cate o intrare pentru fiecare categorie R155-C1..C7.
ATTACK_MAPPINGS: List[AttackMapping] = [
    AttackMapping(
        id_r155="R155-C1",
        capec="CAPEC-122 (Privilege Abuse)",
        cwe="CWE-269 (Improper Privilege Management)",
        atm_tactic="Initial Access",
        attack_ics="T0828 (Loss of Productivity and Revenue)",
        capec_cwe_status=STATUS_VERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/122.html",
        nota=(
            "Abuz de privilegii pe serverele back-end (flota/OEM). Ransomware pe "
            "infrastructura de productie/back-end -> pierdere de disponibilitate "
            "(componenta OT/productie relevanta)."
        ),
    ),
    AttackMapping(
        id_r155="R155-C2",
        capec="CAPEC-94 (Adversary in the Middle)",
        cwe="CWE-300 (Channel Accessible by Non-Endpoint)",
        atm_tactic="Manipulate Environment",
        attack_ics=NU_SE_APLICA,
        capec_cwe_status=STATUS_VERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/94.html",
        nota=(
            "Interceptare/MITM si spoofing de mesaje pe canalele de comunicatie "
            "wireless/V2X ale vehiculului. Fara componenta OT de productie. "
            "Tactica ATM 'Manipulate Environment' (ATM-TA0001) confirmata prin "
            "sursa secundara convergenta cu whitepaper-ul oficial Auto-ISAC "
            "(feb. 2025); incredere: Mediu (sursa primara JS-randata, "
            "neaccesibila integral)."
        ),
    ),
    AttackMapping(
        id_r155="R155-C3",
        capec="CAPEC-186 (Malicious Software Update)",
        cwe="CWE-494 (Download of Code Without Integrity Check)",
        atm_tactic="Persistence",
        attack_ics=NU_SE_APLICA,
        capec_cwe_status=STATUS_VERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/186.html",
        nota=(
            "Livrare de update software/firmware compromis sau nesemnat prin "
            "procesul de actualizare (inclusiv OTA)."
        ),
    ),
    AttackMapping(
        id_r155="R155-C4",
        capec="CAPEC-98 (Phishing)",
        cwe="CWE-451 (User Interface (UI) Misrepresentation of Critical Information)",
        atm_tactic="Initial Access",
        attack_ics=NU_SE_APLICA,
        capec_cwe_status=STATUS_VERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/98.html",
        nota=(
            "Actiuni umane neintentionate: phishing/inginerie sociala asupra "
            "personalului, divulgare accidentala de credentiale/chei. CWE-451 "
            "(UI Misrepresentation of Critical Information) e maparea oficiala "
            "confirmata capec.mitre.org pentru CAPEC-98; CWE-200 (folosit "
            "anterior) a fost eronat."
        ),
    ),
    AttackMapping(
        id_r155="R155-C5",
        capec="CAPEC-390 (Bypassing Physical Security)",
        cwe=NU_SE_APLICA,
        atm_tactic="Initial Access",
        attack_ics=NU_SE_APLICA,
        capec_cwe_status=STATUS_UNVERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/390.html",
        nota=(
            "Conectare de dispozitive neautorizate la portul de diagnoza (OBD) sau "
            "prin canale de conectivitate externa/terte, in lipsa autentificarii. "
            "CAPEC-390 NU are nicio mapare CWE oficiala confirmata pe "
            "capec.mitre.org (pagina declara explicit lipsa mapararii) — "
            "CWE-306 (folosit anterior) a fost o presupunere eronata; nu s-a "
            "inventat un CWE inlocuitor, campul e marcat NU_SE_APLICA."
        ),
    ),
    AttackMapping(
        id_r155="R155-C6",
        capec="CAPEC-242 (Code Injection)",
        cwe="CWE-94 (Improper Control of Generation of Code)",
        atm_tactic="Affect Vehicle Function",
        attack_ics="T0831 (Manipulation of Control)",
        capec_cwe_status=STATUS_VERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/242.html",
        nota=(
            "Injectare de cod si manipulare de date/cod, inclusiv exploatarea de "
            "vulnerabilitati nepatch-uite. In context OT/productie -> manipularea "
            "controlului (componenta ICS relevanta). Tactica ATM 'Affect Vehicle "
            "Function' (ultima din cele 13, echivalentul de 'Impact' adaptat "
            "vehiculului) confirmata prin sursa secundara convergenta cu "
            "whitepaper-ul oficial Auto-ISAC (feb. 2025); incredere: Mediu."
        ),
    ),
    AttackMapping(
        id_r155="R155-C7",
        capec="CAPEC-97 (Cryptanalysis)",
        cwe="CWE-327 (Use of a Broken or Risky Cryptographic Algorithm)",
        atm_tactic="Defense Evasion",
        attack_ics=NU_SE_APLICA,
        capec_cwe_status=STATUS_VERIFIED,
        capec_cwe_source="https://capec.mitre.org/data/definitions/97.html",
        nota=(
            "Control de securitate insuficient (rezidual): folosirea unui "
            "algoritm/protocol criptografic slab sau compromis, care permite "
            "cryptanalysis (spargerea cifrarii), lipsa segmentarii retelei sau "
            "a detectiei intruziunilor (IDS). CWE-327 este cea mai potrivita "
            "dintre cele 5 mapari oficiale CAPEC-97 (CWE-327/1204/1240/1241/"
            "1279, confirmate capec.mitre.org) pentru acest scenariu de "
            "cryptanalysis; CWE-320 (Key Management Errors, folosit anterior) "
            "NU e in lista oficiala si a fost eronat."
        ),
    ),
]


def get_mapping_by_id(id_r155: str) -> AttackMapping:
    """Returneaza maparea dupa id-ul R155, sau ridica ValueError daca nu exista."""
    for m in ATTACK_MAPPINGS:
        if m.id_r155 == id_r155:
            return m
    raise ValueError(f"Mapare de amenintari necunoscuta pentru: {id_r155}")


def validate_attack_mapping_entry(mapping: AttackMapping) -> List[str]:
    """Valideaza statutul CAPEC-CWE si vocabularul ATM al unei intrari."""
    erori: List[str] = []
    capec_match = _REGEX_CAPEC.search(mapping.capec)
    cwe_match = _REGEX_CWE.search(mapping.cwe)

    if mapping.capec_cwe_status not in STATUSURI_SEMANTICE:
        erori.append(
            f"{mapping.id_r155}: statut semantic invalid: {mapping.capec_cwe_status!r}"
        )
    if mapping.atm_tactic not in ATM_TACTICI_PERMISE:
        erori.append(f"{mapping.id_r155}: tactica ATM nepermisa: {mapping.atm_tactic!r}")
    if not capec_match:
        erori.append(f"{mapping.id_r155}: identificator CAPEC absent sau invalid")

    if mapping.capec_cwe_status == STATUS_VERIFIED:
        if not cwe_match:
            erori.append(f"{mapping.id_r155}: relatia VERIFIED trebuie sa contina un CWE")
        elif capec_match and (capec_match.group(), cwe_match.group()) not in RELATII_CAPEC_CWE_VERIFICATE:
            erori.append(
                f"{mapping.id_r155}: relatia {capec_match.group()} <-> "
                f"{cwe_match.group()} nu este in allowlist-ul oficial"
            )
        if not mapping.capec_cwe_source.startswith("https://capec.mitre.org/"):
            erori.append(f"{mapping.id_r155}: relatia VERIFIED nu are sursa CAPEC oficiala")
    elif mapping.capec_cwe_status == STATUS_UNVERIFIED and cwe_match:
        erori.append(
            f"{mapping.id_r155}: statutul UNVERIFIED nu poate publica o relatie CWE"
        )
    return erori


def validate_attack_mappings(
    mappings: Iterable[AttackMapping] = ATTACK_MAPPINGS,
) -> List[str]:
    """Valideaza toate intrarile si acoperirea exacta a categoriilor R155."""
    mappings = list(mappings)
    erori = [eroare for mapping in mappings for eroare in validate_attack_mapping_entry(mapping)]
    ids = [mapping.id_r155 for mapping in mappings]
    ids_r155 = {categorie.id for categorie in r155.R155_CATEGORIES}
    if len(ids) != len(set(ids)):
        erori.append("Maparea contine ID-uri R155 duplicate")
    if set(ids) != ids_r155:
        erori.append("Maparea nu acopera exact categoriile R155 oficiale")
    return erori


def as_table_rows() -> List[dict]:
    """Reprezentare tabelara (list de dict) pentru afisare in Streamlit (st.dataframe)."""
    return [
        {
            "ID R155": m.id_r155,
            "Categorie R155": r155.get_category_by_id(m.id_r155).nume,
            "CAPEC": m.capec,
            "CWE": m.cwe,
            "Auto-ISAC ATM (tactica)": m.atm_tactic,
            "ATT&CK for ICS": m.attack_ics,
            "Statut CAPEC-CWE": m.capec_cwe_status,
            "Sursa CAPEC-CWE": m.capec_cwe_source,
            "Nota": m.nota,
        }
        for m in ATTACK_MAPPINGS
    ]
