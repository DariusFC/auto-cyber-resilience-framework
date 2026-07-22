"""
modules/nis2.py

Mapare ilustrativa a obligatiilor NIS2 (transpusa in Romania prin OUG 155/2024)
pentru profilul de organizatie ales pentru acest POC:
    - Tip entitate: ESENTIALA
    - Sector: automotive / furnizor de componente critice

Continutul reflecta structura generala publica a obligatiilor NIS2
(masuri de management al riscului, guvernanta, raportare de incidente,
securitatea lantului de aprovizionare) si NU constituie consultanta juridica.
Fiecare obligatie este corelata (unde e relevant) cu una sau mai multe
categorii UN R155 Annex 5, pentru a sustine trasabilitatea intre standarde.
"""

from dataclasses import dataclass, field
from typing import List


PROFIL_ENTITATE = "Entitate esentiala"
PROFIL_SECTOR = "Automotive / furnizor de componente critice"
PROFIL_DISCLAIMER = (
    "Profil ilustrativ ales pentru POC; incadrarea juridica reala a unei "
    "organizatii necesita analiza activitatilor, dimensiunii si criteriilor "
    "din legislatia aplicabila."
)
STATUSURI_PERMISE = {"Implementat", "Partial", "Neimplementat"}


@dataclass
class NIS2Obligation:
    id: str
    titlu: str
    descriere: str
    termen_indicativ: str
    categorii_r155_asociate: List[str] = field(default_factory=list)


NIS2_OBLIGATIONS: List[NIS2Obligation] = [
    NIS2Obligation(
        id="NIS2-01",
        titlu="Masuri de management al riscului cibernetic",
        descriere=(
            "Implementarea de masuri tehnice, operationale si organizatorice "
            "proportionale cu riscul, care sa acopere securitatea retelelor si "
            "sistemelor informatice folosite pentru operatiuni si servicii."
        ),
        termen_indicativ="Continuu / revizuire periodica",
        categorii_r155_asociate=["R155-C1", "R155-C6", "R155-C7"],
    ),
    NIS2Obligation(
        id="NIS2-02",
        titlu="Guvernanta si responsabilitatea conducerii",
        descriere=(
            "Organele de conducere aproba si supravegheaza masurile de "
            "management al riscului cibernetic si raspund pentru conformitate; "
            "membrii conducerii urmeaza formare profesionala acreditata."
        ),
        termen_indicativ=(
            "Curs acreditat (OUG nu precizeaza aici o periodicitate) / "
            "continuu (supraveghere)"
        ),
        categorii_r155_asociate=["R155-C4"],
    ),
    NIS2Obligation(
        id="NIS2-03",
        titlu="Notificare de avertizare timpurie (early warning)",
        descriere=(
            "Transmiterea unei notificari initiale catre autoritatea/CSIRT "
            "competenta in cel mult 24 de ore de la luarea la cunostinta a "
            "unui incident semnificativ."
        ),
        termen_indicativ="24 de ore de la luarea la cunostinta",
        categorii_r155_asociate=["R155-C1", "R155-C2", "R155-C3"],
    ),
    NIS2Obligation(
        id="NIS2-04",
        titlu="Notificare de incident (raport intermediar)",
        descriere=(
            "Transmiterea unei notificari de incident cu detalii privind "
            "severitatea si impactul, in cel mult 72 de ore de la luarea la cunostinta."
        ),
        termen_indicativ="72 de ore de la luarea la cunostinta",
        categorii_r155_asociate=["R155-C1", "R155-C2", "R155-C3", "R155-C6"],
    ),
    NIS2Obligation(
        id="NIS2-05",
        titlu="Raport final de incident",
        descriere=(
            "Transmiterea unui raport final, incluzand descrierea incidentului, "
            "cauza probabila, masurile de atenuare aplicate si impactul transfrontalier, "
            "in cel mult o luna de la notificarea incidentului."
        ),
        termen_indicativ="1 luna de la notificare",
        categorii_r155_asociate=["R155-C1", "R155-C6"],
    ),
    NIS2Obligation(
        id="NIS2-06",
        titlu="Securitatea lantului de aprovizionare (supply chain)",
        descriere=(
            "Evaluarea si gestionarea riscurilor cibernetice asociate "
            "furnizorilor directi si prestatorilor de servicii, inclusiv "
            "calitatea practicilor de dezvoltare securizata ale acestora."
        ),
        termen_indicativ="Continuu / la fiecare relatie noua cu furnizor",
        categorii_r155_asociate=["R155-C1", "R155-C5"],
    ),
    NIS2Obligation(
        id="NIS2-07",
        titlu="Gestionarea vulnerabilitatilor si managementul patch-urilor",
        descriere=(
            "Proces documentat de identificare, evaluare si remediere a "
            "vulnerabilitatilor in sisteme, aplicatii si componente software."
        ),
        termen_indicativ="Continuu",
        categorii_r155_asociate=["R155-C3", "R155-C6"],
    ),
    NIS2Obligation(
        id="NIS2-08",
        titlu="Continuitatea activitatii si managementul crizelor",
        descriere=(
            "Planuri de backup, recuperare in caz de dezastru (DRP) si "
            "management al crizelor, testate periodic."
        ),
        termen_indicativ="Periodic / dupa schimbari semnificative",
        categorii_r155_asociate=["R155-C1", "R155-C7"],
    ),
    NIS2Obligation(
        id="NIS2-09",
        titlu="Criptografie si securitatea comunicatiilor",
        descriere=(
            "Utilizarea criptografiei si, dupa caz, a criptarii, precum si "
            "politici de control al accesului si management al activelor."
        ),
        termen_indicativ="Continuu",
        categorii_r155_asociate=["R155-C2", "R155-C7"],
    ),
    NIS2Obligation(
        id="NIS2-10",
        titlu="Securitate in achizitia, dezvoltarea si mentenanta sistemelor",
        descriere=(
            "Integrarea securitatii cibernetice in ciclul de viata al "
            "sistemelor, inclusiv politici de divulgare a vulnerabilitatilor."
        ),
        termen_indicativ="Continuu / la fiecare proiect nou",
        categorii_r155_asociate=["R155-C3", "R155-C6"],
    ),
]


def as_table_rows() -> List[dict]:
    """Reprezentare tabelara pentru afisare in Streamlit."""
    return [
        {
            "ID": ob.id,
            "Obligatie": ob.titlu,
            "Descriere": ob.descriere,
            "Termen indicativ": ob.termen_indicativ,
            "Categorii R155 asociate": ", ".join(ob.categorii_r155_asociate),
        }
        for ob in NIS2_OBLIGATIONS
    ]


def compute_coverage_summary(status_by_id: dict) -> dict:
    """
    Calculeaza un sumar de acoperire pe baza statusului de auto-evaluare introdus
    de utilizator in UI (status_by_id: {obligation_id: "Implementat"/"Partial"/"Neimplementat"}).
    Nu contine nicio valoare hardcodata — totul este derivat din input.
    """
    total = len(NIS2_OBLIGATIONS)
    if total == 0:
        return {"total": 0, "implementat": 0, "partial": 0, "neimplementat": 0, "procent_acoperire": 0.0}

    counts = {"Implementat": 0, "Partial": 0, "Neimplementat": 0}
    for ob in NIS2_OBLIGATIONS:
        status = status_by_id.get(ob.id, "Neimplementat")
        if status not in STATUSURI_PERMISE:
            raise ValueError(
                f"Status NIS2 invalid pentru {ob.id}: {status!r}; "
                f"valori permise: {sorted(STATUSURI_PERMISE)}"
            )
        counts[status] += 1

    # Scor de acoperire: Implementat = 1 punct, Partial = 0.5 puncte
    scor = counts["Implementat"] * 1.0 + counts["Partial"] * 0.5
    procent_acoperire = round(100.0 * scor / total, 1)

    return {
        "total": total,
        "implementat": counts["Implementat"],
        "partial": counts["Partial"],
        "neimplementat": counts["Neimplementat"],
        "procent_acoperire": procent_acoperire,
    }
