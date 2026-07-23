"""
modules/uat.py

User Acceptance Testing (UAT) — Job 8, partea lipsa.

Job 8, asa cum a fost formulat de utilizator, cerea "Testare Usoara, Feedback
si Simulare de Raspuns la Incidente — validarea interfetei si a fluxurilor de
alerta prin teste rapide de UTILIZABILITATE (User Acceptance Testing)". Ce
exista in `modules/incident_sim.py` acopera doar simularea de incident (doua
butoane cu alerte statice); NU exista niciun mecanism prin care un evaluator
uman (sef de departament / operator economic) sa parcurga aplicatia si sa
lase feedback structurat. Un audit extern a confirmat aceasta gaura
(`_projects/proof/audit_jobs_1_9.md`: "acceptanta umana nu poate fi simulata
de pytest").

Acest modul ADAUGA acea functionalitate, fara sa atinga `incident_sim.py`:

- un checklist de utilizabilitate (sarcini concrete, raspuns Da/Partial/Nu +
  comentariu optional);
- un formular scurt de feedback (departament, rating 1-5, comentarii libere);
- persistare LOCALA intr-un fisier CSV (`_data/uat_feedback.csv`), creat DOAR
  la primul submit real — nu la import si nu la simpla afisare a paginii;
- un sumar calculat LIVE din CSV (nu hardcodat) al feedback-ului deja
  colectat.

Regula "zero retea": `salveaza_feedback_uat` scrie exclusiv pe disc local,
niciun apel HTTP/socket.
"""

from __future__ import annotations

import csv
import os
from datetime import datetime, timezone
from typing import Dict, List, Optional

CSV_PATH = "_data/uat_feedback.csv"

DEPARTAMENTE_VALIDE = ["Management", "Financiar", "HR", "IT-Dev", "Legal", "Altul"]

RATING_MIN = 1
RATING_MAX = 5

RASPUNSURI_CHECKLIST_VALIDE = ["Da", "Partial", "Nu"]

# Sarcinile checklist-ului de utilizabilitate (Job 8 — UAT propriu-zis).
SARCINI_CHECKLIST = [
    {
        "id": "risc_curent",
        "text": "Am gasit nivelul de risc curent (semafor) al organizatiei.",
    },
    {
        "id": "impact_financiar",
        "text": "Am inteles impactul financiar estimat pentru un scenariu de risc.",
    },
    {
        "id": "departament_nis2",
        "text": "Am gasit la ce departament/rol se aplica o obligatie NIS2.",
    },
    {
        "id": "date_ilustrative",
        "text": "Am inteles diferenta dintre datele ilustrative (POC) si date reale.",
    },
    {
        "id": "raport_executiv",
        "text": "Am gasit unde descarc raportul executiv.",
    },
    {
        "id": "alerta_incident",
        "text": "Am inteles cum o alerta de incident se leaga de impactul financiar afisat.",
    },
]

CSV_FIELDNAMES = (
    ["timestamp_utc", "departament", "rating_claritate"]
    + [f"checklist_{item['id']}" for item in SARCINI_CHECKLIST]
    + [f"comentariu_{item['id']}" for item in SARCINI_CHECKLIST]
    + ["comentarii_libere"]
)


class UatValidationError(ValueError):
    """Ridicata la date de feedback UAT invalide (departament/rating/checklist)."""


def valideaza_feedback_uat(
    departament: str,
    rating_claritate: int,
    raspunsuri_checklist: Dict[str, str],
) -> None:
    """
    Validare minima a datelor de feedback UAT. Ridica UatValidationError
    daca ceva e in afara valorilor acceptate; nu modifica nimic pe disc.
    """
    if departament not in DEPARTAMENTE_VALIDE:
        raise UatValidationError(
            f"Departament invalid: {departament!r}. Valori acceptate: {DEPARTAMENTE_VALIDE}."
        )

    if not isinstance(rating_claritate, int) or isinstance(rating_claritate, bool):
        raise UatValidationError("Rating-ul de claritate trebuie sa fie un numar intreg.")

    if not (RATING_MIN <= rating_claritate <= RATING_MAX):
        raise UatValidationError(
            f"Rating-ul de claritate trebuie sa fie intre {RATING_MIN} si {RATING_MAX}."
        )

    for item in SARCINI_CHECKLIST:
        raspuns = raspunsuri_checklist.get(item["id"])
        if raspuns not in RASPUNSURI_CHECKLIST_VALIDE:
            raise UatValidationError(
                f"Raspuns invalid pentru sarcina '{item['id']}': {raspuns!r}. "
                f"Valori acceptate: {RASPUNSURI_CHECKLIST_VALIDE}."
            )


def salveaza_feedback_uat(
    departament: str,
    rating_claritate: int,
    raspunsuri_checklist: Dict[str, str],
    comentarii_checklist: Optional[Dict[str, str]] = None,
    comentarii_libere: str = "",
    csv_path: str = CSV_PATH,
) -> str:
    """
    Valideaza si persista un raspuns de feedback UAT ca rand nou in CSV
    (`_data/uat_feedback.csv` implicit). Creeaza fisierul + header-ul daca nu
    exista inca; adauga (append) la apelurile ulterioare. Testabila fara
    Streamlit — nu importa `streamlit`.

    Returneaza calea fisierului CSV scris.
    """
    valideaza_feedback_uat(departament, rating_claritate, raspunsuri_checklist)

    comentarii_checklist = comentarii_checklist or {}

    director = os.path.dirname(csv_path)
    if director:
        os.makedirs(director, exist_ok=True)

    fisier_exista_deja = os.path.exists(csv_path)

    rand = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "departament": departament,
        "rating_claritate": rating_claritate,
    }
    for item in SARCINI_CHECKLIST:
        rand[f"checklist_{item['id']}"] = raspunsuri_checklist[item["id"]]
        rand[f"comentariu_{item['id']}"] = comentarii_checklist.get(item["id"], "")
    rand["comentarii_libere"] = comentarii_libere

    with open(csv_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        if not fisier_exista_deja:
            writer.writeheader()
        writer.writerow(rand)

    return csv_path


def incarca_feedback_uat(csv_path: str = CSV_PATH) -> List[Dict[str, str]]:
    """Citeste toate randurile de feedback deja colectate. [] daca fisierul nu exista."""
    if not os.path.exists(csv_path):
        return []
    with open(csv_path, "r", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def calculeaza_sumar_uat(csv_path: str = CSV_PATH) -> Dict[str, object]:
    """
    Calculeaza LIVE (din CSV, nicio cifra hardcodata) un sumar al
    feedback-ului deja colectat:
      - numar_raspunsuri
      - medie_rating (None daca nu exista niciun raspuns)
      - procent_checklist_da (procentul global de raspunsuri "Da" pe toate
        sarcinile checklist-ului din toate raspunsurile; None daca nu exista
        niciun raspuns)
      - distributie_departamente: dict departament -> numar raspunsuri
    """
    randuri = incarca_feedback_uat(csv_path)

    numar_raspunsuri = len(randuri)
    if numar_raspunsuri == 0:
        return {
            "numar_raspunsuri": 0,
            "medie_rating": None,
            "procent_checklist_da": None,
            "distributie_departamente": {},
        }

    suma_rating = sum(int(r["rating_claritate"]) for r in randuri)
    medie_rating = suma_rating / numar_raspunsuri

    total_intrebari = 0
    total_da = 0
    for r in randuri:
        for item in SARCINI_CHECKLIST:
            valoare = r.get(f"checklist_{item['id']}")
            if valoare is None or valoare == "":
                continue
            total_intrebari += 1
            if valoare == "Da":
                total_da += 1

    procent_checklist_da = (100.0 * total_da / total_intrebari) if total_intrebari else None

    distributie_departamente: Dict[str, int] = {}
    for r in randuri:
        dep = r.get("departament", "")
        distributie_departamente[dep] = distributie_departamente.get(dep, 0) + 1

    return {
        "numar_raspunsuri": numar_raspunsuri,
        "medie_rating": medie_rating,
        "procent_checklist_da": procent_checklist_da,
        "distributie_departamente": distributie_departamente,
    }


def render_uat_section() -> None:
    """Render Streamlit pentru sectiunea de UAT (checklist + feedback + sumar)."""
    import streamlit as st

    st.subheader("Testare de acceptanta (UAT) — feedback utilizator")
    st.caption(
        "Date ILUSTRATIVE POC. Acest formular demonstreaza un proces real de "
        "User Acceptance Testing: parcurgeti aplicatia ca un sef de "
        "departament sau operator economic, bifati checklist-ul de mai jos "
        "si lasati feedback. Scopul este demonstrarea procesului de UAT, NU "
        "colectarea de date reale de la angajati Aumovio."
    )
    # Formularea anterioara ("salvate STRICT local ... nu parasesc acest
    # mediu") era corecta doar cand aplicatia rula pe calculatorul propriu al
    # utilizatorului. Intr-un deploy public (ex. Streamlit Community Cloud),
    # "local" inseamna serverul de hosting, comun tuturor vizitatorilor — a
    # lasa vechiul text ar induce in eroare (regula "Nu minti").
    st.warning(
        "**Nu introduceti date confidentiale, personale sau informatii "
        "interne Aumovio.** Raspunsurile se scriu intr-un fisier "
        "(`_data/uat_feedback.csv`) pe masina care ruleaza aplicatia. Daca "
        "aceasta instanta este publica, acel fisier se afla pe serverul de "
        "hosting, este comun tuturor vizitatorilor si NU este stocare "
        "durabila (se pierde la restart). Nu exista autentificare pe acest "
        "POC."
    )

    with st.form("form_uat_feedback"):
        st.markdown("**Checklist de utilizabilitate**")
        raspunsuri_checklist: Dict[str, str] = {}
        comentarii_checklist: Dict[str, str] = {}
        for item in SARCINI_CHECKLIST:
            raspunsuri_checklist[item["id"]] = st.radio(
                item["text"],
                RASPUNSURI_CHECKLIST_VALIDE,
                index=0,
                horizontal=True,
                key=f"uat_checklist_{item['id']}",
            )
            comentarii_checklist[item["id"]] = st.text_input(
                "Comentariu optional",
                key=f"uat_comentariu_{item['id']}",
                label_visibility="collapsed",
                placeholder="Comentariu optional...",
            )

        st.markdown("**Feedback general**")
        departament = st.selectbox("Departament", DEPARTAMENTE_VALIDE, key="uat_departament")
        rating_claritate = st.slider(
            "Claritate generala a aplicatiei (1 = neclara, 5 = foarte clara)",
            min_value=RATING_MIN,
            max_value=RATING_MAX,
            value=3,
            key="uat_rating",
        )
        comentarii_libere = st.text_area(
            "Comentarii / probleme intampinate", key="uat_comentarii_libere"
        )

        submis = st.form_submit_button("Trimite feedback UAT")

    if submis:
        try:
            salveaza_feedback_uat(
                departament=departament,
                rating_claritate=int(rating_claritate),
                raspunsuri_checklist=raspunsuri_checklist,
                comentarii_checklist=comentarii_checklist,
                comentarii_libere=comentarii_libere,
            )
            st.success(
                "Feedback salvat local, in _data/uat_feedback.csv. Multumim!"
            )
        except UatValidationError as exc:
            st.error(f"Feedback invalid: {exc}")

    st.markdown("---")
    st.markdown("**Sumar feedback colectat pana acum**")

    sumar = calculeaza_sumar_uat()
    if sumar["numar_raspunsuri"] == 0:
        st.info("Niciun raspuns UAT colectat inca in acest mediu.")
        return

    col1, col2, col3 = st.columns(3)
    col1.metric("Raspunsuri", sumar["numar_raspunsuri"])
    col2.metric("Rating mediu claritate", f"{sumar['medie_rating']:.2f} / 5")
    col3.metric(
        "Sarcini bifate 'Da'",
        f"{sumar['procent_checklist_da']:.0f}%" if sumar["procent_checklist_da"] is not None else "N/A",
    )
    st.caption(
        "Distributie pe departament: "
        + ", ".join(f"{dep}: {n}" for dep, n in sumar["distributie_departamente"].items())
    )
