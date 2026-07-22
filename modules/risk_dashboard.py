"""
modules/risk_dashboard.py

Dashboard vizual & semafor de risc, calculat LIVE din feed-ul OSINT sintetic local
(_data/osint_feed.json, ingerat prin modules.osint.ingest_osint_feed() +
with_r155_mapping()) — sesiunea 12, JOB 6.

Context (vezi runbook.md, Sesiunea 12 — JOB 6): utilizatorul a primit un
draft extern ("Gemini") pentru acest tab, cu cifre hardcodate ("2 Amenintari
Active", "5 Vulnerabilitati") si un tabel de alerte fix, complet deconectat
de feed. Acel draft a fost respins partial de Orchestrator — s-au
pastrat DOAR ideile de UX (carduri semafor, limbaj de business, expander
non-tehnic), NU cifrele sau tabelul fix. Acest modul recalculeaza totul din
datele curente din fisier de fiecare data cand e apelat.

Praguri semafor — sursa: CVSS v3.1 Specification Document, FIRST.org
(https://www.first.org/cvss/v3-1/specification-document), sectiunea
"Qualitative Severity Rating Scale":
    None      0.0
    Low       0.1 - 3.9
    Medium    4.0 - 6.9
    High      7.0 - 8.9
    Critical  9.0 - 10.0
Aceste benzi sunt STANDARDUL OFICIAL CVSS, nu o alegere arbitrara a acestui
POC. Regula de mapare pe semafor (documentata explicit, nu ascunsa):
    Critical (9.0-10.0) si High (7.0-8.9)  -> ROSU
    Medium   (4.0-6.9)                     -> GALBEN
    Low      (0.1-3.9)                     -> VERDE
    (0.0 nu apare in feed-ul curent; tratat totusi ca VERDE mai jos, fiind
    sub pragul Low, pentru a nu lasa valori nemapate.)

Legatura cu impact financiar (Open FAIR simplificat, modules/simple_fair.py):
o alerta din banda ROSIE primeste o suma EUR estimata DOAR daca technique_id
al inregistrarii se regaseste explicit in TECHNIQUE_TO_FAIR_SCENARIO de mai
jos (legatura verificata manual intre CVE-urile din feed si scenariile FAIR
existente din modules/scenarios.py — vezi comentariile din modules/osint.py
la CVE-2026-AUMO-005/006). Daca nu exista o legatura directa documentata,
NU se inventeaza o suma — campul ramane None (afisat ca "N/A" in UI),
conform regulii "Nu inventa" (onestitate peste completitudine).

Traducerea R155 -> "plain English" de business (R155_BUSINESS_IMPACT de mai
jos) este o PARAFRAZARE a campurilor `descriere`/`exemple_amenintari` deja
existente in modules/r155.py, nu text inventat fara baza.
"""

from typing import Dict, Optional, Tuple

import pandas as pd

from modules import osint, r155, simple_fair

# --- Praguri semafor CVSS v3.1 (FIRST.org) ---------------------------------

NIVEL_ROSU = "Rosu"
NIVEL_GALBEN = "Galben"
NIVEL_VERDE = "Verde"

EMOJI_NIVEL = {
    NIVEL_ROSU: "\U0001F534",     # cerc rosu
    NIVEL_GALBEN: "\U0001F7E1",   # cerc galben
    NIVEL_VERDE: "\U0001F7E2",    # cerc verde
}

SENTINELA_UNMAPPED = osint.SENTINELA_NEMAPAT  # "UNMAPPED" — reexport pentru consistenta


def clasifica_severitate_cvss(cvss_score: float) -> str:
    """Returneaza banda calitativa oficiala CVSS, separat de semaforul UX."""
    valoare = float(cvss_score)
    if not (0.0 <= valoare <= 10.0):
        raise ValueError(f"cvss_score in afara intervalului [0.0, 10.0]: {valoare}")
    if valoare >= 9.0:
        return "Critical"
    if valoare >= 7.0:
        return "High"
    if valoare >= 4.0:
        return "Medium"
    if valoare > 0.0:
        return "Low"
    return "None"


def clasifica_semafor_cvss(cvss_score: float) -> str:
    """
    Clasifica un scor CVSS (0.0-10.0) intr-un nivel de semafor, folosind
    benzile oficiale CVSS v3.1 (FIRST.org, vezi docstring de modul):

        >= 9.0            -> Critical -> ROSU
        >= 7.0 si < 9.0    -> High     -> ROSU
        >= 4.0 si < 7.0    -> Medium   -> GALBEN
        >  0.0 si < 4.0    -> Low      -> VERDE
        == 0.0             -> None     -> VERDE (sub pragul Low)

    Ridica ValueError daca valoarea nu e numerica sau e in afara [0.0, 10.0].
    """
    valoare = float(cvss_score)
    if not (0.0 <= valoare <= 10.0):
        raise ValueError(f"cvss_score in afara intervalului [0.0, 10.0]: {valoare}")
    if valoare >= 9.0:
        return NIVEL_ROSU
    if valoare >= 7.0:
        return NIVEL_ROSU
    if valoare >= 4.0:
        return NIVEL_GALBEN
    return NIVEL_VERDE


def with_semafor(df: pd.DataFrame) -> pd.DataFrame:
    """
    Adauga la DataFrame-ul OSINT (deja trecut prin osint.with_r155_mapping,
    daca se doreste coloana 'categorie_r155') coloana 'nivel_semafor',
    calculata LIVE din 'cvss_score' cu clasifica_semafor_cvss.
    """
    df_rezultat = df.copy()
    df_rezultat["nivel_semafor"] = df_rezultat["cvss_score"].apply(clasifica_semafor_cvss)
    df_rezultat["severitate_cvss"] = df_rezultat["cvss_score"].apply(clasifica_severitate_cvss)
    return df_rezultat


def incarca_dashboard_df() -> pd.DataFrame:
    """
    Incarca feed-ul OSINT sintetic local (ingest_osint_feed), adauga maparea R155
    (with_r155_mapping) si semaforul CVSS (with_semafor). Punct unic de
    intrare pentru tab-ul de dashboard din app_automotive.py.
    """
    df = osint.ingest_osint_feed()
    df = osint.with_r155_mapping(df)
    df = with_semafor(df)
    return df


def sumar_semafor(df: pd.DataFrame) -> Dict[str, int]:
    """
    Numara LIVE, din DataFrame-ul dat (trebuie sa aiba coloana
    'nivel_semafor'), cate inregistrari sunt in fiecare nivel de semafor,
    plus cate inregistrari au categoria R155 'UNMAPPED' (nu se ascunde
    nemaparea — consistent cu conventia din modules/osint.py).

    Returneaza un dict cu cheile: "Rosu", "Galben", "Verde", "total",
    "unmapped_r155".
    """
    counts = df["nivel_semafor"].value_counts()
    sumar = {
        NIVEL_ROSU: int(counts.get(NIVEL_ROSU, 0)),
        NIVEL_GALBEN: int(counts.get(NIVEL_GALBEN, 0)),
        NIVEL_VERDE: int(counts.get(NIVEL_VERDE, 0)),
        "total": int(len(df)),
    }
    if "categorie_r155" in df.columns:
        sumar["unmapped_r155"] = int((df["categorie_r155"] == SENTINELA_UNMAPPED).sum())
    else:
        sumar["unmapped_r155"] = 0
    return sumar


# --- Legatura ROSU -> impact financiar FAIR (doar unde exista, nu inventat) -

# Mapare EXPLICITA si documentata technique_id -> nume scenariu FAIR (cheie in
# modules.simple_fair.presetari_ilustrative()). Constructie manuala, verificata
# pe descrierile din modules/osint.py:
# - CVE-2026-AUMO-005 (T1486, criptare ransomware a backup-ului) si
#   CVE-2026-AUMO-006 (T1490, stergere mecanisme de recuperare) sunt descrise
#   EXPLICIT in feed ca facand parte din scenariul
#   "Ransomware tip Continental 2022 (ilustrativ)".
# - Niciun alt technique_id din feed-ul curent (T1190, T1195, T1133, T1078,
#   T1530, AML.T0051.000, AML.T0051.001) nu are o legatura documentata directa
#   cu scenariul "Compromitere chei criptografice Fairnet On-Premise
#   (ilustrativ)" — de aceea acele alerte NU primesc o suma EUR (raman N/A),
#   in loc sa se forteze o legatura nefondata.
TECHNIQUE_TO_FAIR_SCENARIO = {
    "T1486": "Ransomware tip Continental 2022 (ilustrativ)",
    "T1490": "Ransomware tip Continental 2022 (ilustrativ)",
}


def leaga_impact_fair(technique_id: Optional[str]) -> Tuple[Optional[str], Optional[float]]:
    """
    Pentru un technique_id dat, incearca sa gaseasca o legatura documentata
    cu un scenariu FAIR ilustrativ (TECHNIQUE_TO_FAIR_SCENARIO). Daca exista,
    foloseste presetarile deja calculate in modules.simple_fair.presetari_ilustrative()
    (Loss Exposure = probabilitate_anuala x impact_eur, derivat din
    modules/scenarios.py — nicio cifra noua nu e calculata aici).

    Returneaza (nume_scenariu, expunere_eur) daca exista legatura, altfel
    (None, None) — NU se inventeaza o suma cand nu exista o legatura directa
    documentata (regula "Nu inventa").
    """
    if technique_id is None:
        return None, None
    nume_scenariu = TECHNIQUE_TO_FAIR_SCENARIO.get(str(technique_id))
    if nume_scenariu is None:
        return None, None
    presetari = simple_fair.presetari_ilustrative()
    preset = presetari.get(nume_scenariu)
    if preset is None:
        # Scenariul a fost redenumit/eliminat din modules/scenarios.py -
        # legatura documentata nu mai e valida; nu inventam o suma.
        return nume_scenariu, None
    expunere = simple_fair.calculeaza_expunere_pierdere(preset.probabilitate_anuala, preset.impact_eur)
    return nume_scenariu, expunere


# --- Traducere R155 -> impact de business (plain English), parafrazare -----

# Parafrazare a campurilor descriere/exemple_amenintari deja existente in
# modules/r155.py (nu text inventat fara baza) — o propozitie scurta de
# impact de business per categorie, pentru audienta non-tehnica.
R155_BUSINESS_IMPACT = {
    "R155-C1": "Risc de acces neautorizat la servere back-end / intrerupere a serviciilor de flota si update.",
    "R155-C2": "Risc de interceptare sau injectare de mesaje pe canalele de comunicare ale vehiculului.",
    "R155-C3": "Risc de update software/firmware compromis sau blocat (inclusiv OTA).",
    "R155-C4": "Risc generat de erori umane sau inginerie sociala asupra personalului.",
    "R155-C5": "Risc de acces neautorizat prin conexiuni externe (porturi de diagnoza, dispozitive/aplicatii terte).",
    "R155-C6": "Risc de manipulare a datelor/codului sau exploatare a unor vulnerabilitati software.",
    "R155-C7": "Risc rezidual generat de controale de securitate sau configurare insuficiente.",
}

IMPACT_BUSINESS_UNMAPPED = (
    "Categorie de amenintare fara corespondenta directa in taxonomia R155 folosita "
    "in acest POC — necesita evaluare manuala suplimentara inainte de a fi incadrata."
)


def impact_business_r155(categorie_r155: str) -> str:
    """
    Traduce o categorie R155 (sau sentinela 'UNMAPPED') intr-o propozitie
    scurta de impact de business, bazata pe R155_BUSINESS_IMPACT de mai sus
    (parafrazare a modules/r155.py, nu text nou nefondat).
    """
    if categorie_r155 == SENTINELA_UNMAPPED:
        return IMPACT_BUSINESS_UNMAPPED
    return R155_BUSINESS_IMPACT.get(
        categorie_r155,
        "Categorie R155 necunoscuta — verifica taxonomia din modules/r155.py.",
    )


def tabel_alerte_rosii(df: pd.DataFrame) -> pd.DataFrame:
    """
    Construieste tabelul de alerte pentru banda ROSIE (Critical/High CVSS),
    cu coloanele cerute pentru tab-ul de dashboard:
    Nivel (emoji), CVE, Componenta, Categorie R155, Impact Business (plain
    English), CVSS, Scenariu FAIR legat (sau None), Impact estimat EUR/an
    (sau None -> afisat "N/A" in UI, NU o suma inventata).

    Presupune ca df are deja coloanele 'nivel_semafor' si 'categorie_r155'
    (vezi incarca_dashboard_df()).
    """
    df_rosu = df[df["nivel_semafor"] == NIVEL_ROSU].copy()

    randuri = []
    for _, rand in df_rosu.iterrows():
        technique_id = rand.get("technique_id")
        nume_scenariu, expunere_eur = leaga_impact_fair(technique_id)
        randuri.append({
            "Nivel": f"{EMOJI_NIVEL[NIVEL_ROSU]} {NIVEL_ROSU}",
            "CVE": rand.get("cve_id"),
            "Componenta": rand.get("component"),
            "Categorie R155": rand.get("categorie_r155"),
            "Impact Business": impact_business_r155(rand.get("categorie_r155")),
            "CVSS": rand.get("cvss_score"),
            "Scenariu FAIR legat": nume_scenariu if nume_scenariu else "N/A (fara legatura documentata)",
            "Impact estimat (EUR/an)": (
                f"{expunere_eur:,.0f}" if expunere_eur is not None else "N/A"
            ),
        })
    return pd.DataFrame(randuri)
