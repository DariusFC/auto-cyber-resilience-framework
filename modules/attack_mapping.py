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
"""

from dataclasses import dataclass
from typing import List

from modules import r155

# Marcaj folosit acolo unde stratul nu are o corespondenta relevanta
# (ex. ATT&CK for ICS pentru categorii fara componenta OT/productie).
NU_SE_APLICA = "-"


@dataclass(frozen=True)
class AttackMapping:
    id_r155: str
    capec: str
    cwe: str
    atm_tactic: str
    attack_ics: str
    nota: str


# Mapare ilustrativa, cate o intrare pentru fiecare categorie R155-C1..C7.
ATTACK_MAPPINGS: List[AttackMapping] = [
    AttackMapping(
        id_r155="R155-C1",
        capec="CAPEC-122 (Privilege Abuse)",
        cwe="CWE-269 (Improper Privilege Management)",
        atm_tactic="Initial Access",
        attack_ics="T0828 (Loss of Productivity and Revenue)",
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
        atm_tactic="Manipulation",
        attack_ics=NU_SE_APLICA,
        nota=(
            "Interceptare/MITM si spoofing de mesaje pe canalele de comunicatie "
            "wireless/V2X ale vehiculului. Fara componenta OT de productie."
        ),
    ),
    AttackMapping(
        id_r155="R155-C3",
        capec="CAPEC-186 (Malicious Software Update)",
        cwe="CWE-494 (Download of Code Without Integrity Check)",
        atm_tactic="Persistence",
        attack_ics=NU_SE_APLICA,
        nota=(
            "Livrare de update software/firmware compromis sau nesemnat prin "
            "procesul de actualizare (inclusiv OTA)."
        ),
    ),
    AttackMapping(
        id_r155="R155-C4",
        capec="CAPEC-98 (Phishing)",
        cwe="CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor)",
        atm_tactic="Initial Access",
        attack_ics=NU_SE_APLICA,
        nota=(
            "Actiuni umane neintentionate: phishing/inginerie sociala asupra "
            "personalului, divulgare accidentala de credentiale/chei."
        ),
    ),
    AttackMapping(
        id_r155="R155-C5",
        capec="CAPEC-390 (Bypassing Physical Security)",
        cwe="CWE-306 (Missing Authentication for Critical Function)",
        atm_tactic="Initial Access",
        attack_ics=NU_SE_APLICA,
        nota=(
            "Conectare de dispozitive neautorizate la portul de diagnoza (OBD) sau "
            "prin canale de conectivitate externa/terte, in lipsa autentificarii."
        ),
    ),
    AttackMapping(
        id_r155="R155-C6",
        capec="CAPEC-242 (Code Injection)",
        cwe="CWE-94 (Improper Control of Generation of Code)",
        atm_tactic="Manipulation",
        attack_ics="T0831 (Manipulation of Control)",
        nota=(
            "Injectare de cod si manipulare de date/cod, inclusiv exploatarea de "
            "vulnerabilitati nepatch-uite. In context OT/productie -> manipularea "
            "controlului (componenta ICS relevanta)."
        ),
    ),
    AttackMapping(
        id_r155="R155-C7",
        capec="CAPEC-97 (Cryptanalysis)",
        cwe="CWE-320 (Key Management Errors)",
        atm_tactic="Defense Evasion",
        attack_ics=NU_SE_APLICA,
        nota=(
            "Control de securitate insuficient (rezidual): gestionare slaba a "
            "cheilor criptografice, lipsa segmentarii retelei sau a detectiei "
            "intruziunilor (IDS)."
        ),
    ),
]


def get_mapping_by_id(id_r155: str) -> AttackMapping:
    """Returneaza maparea dupa id-ul R155, sau ridica ValueError daca nu exista."""
    for m in ATTACK_MAPPINGS:
        if m.id_r155 == id_r155:
            return m
    raise ValueError(f"Mapare de amenintari necunoscuta pentru: {id_r155}")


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
            "Nota": m.nota,
        }
        for m in ATTACK_MAPPINGS
    ]
