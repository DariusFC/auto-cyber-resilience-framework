"""
modules/r155.py

Taxonomia ilustrativa a categoriilor de amenintari conform UN R155 Annex 5
(cunostinte publice generale despre structura reglementarii, fara a reproduce
textul oficial). Folosita ca nucleu de referinta pentru corelarea cu
scenariile de risc cuantificate Open FAIR (modules/fair.py, modules/scenarios.py).

NOTA: Continutul este ilustrativ, pentru un proiect POC academic. Nu inlocuieste
consultarea textului oficial UN R155 pentru scopuri de conformitate reala.
"""

from dataclasses import dataclass
from typing import List


@dataclass(frozen=True)
class R155Category:
    id: str
    nume: str
    descriere: str
    exemple_amenintari: List[str]


# Cele 7 categorii de amenintari la nivel inalt, Annex 5 Part A (structura publica generala)
R155_CATEGORIES: List[R155Category] = [
    R155Category(
        id="R155-C1",
        nume="Amenintari privind serverele back-end",
        descriere=(
            "Atacuri care exploateaza serverele back-end folosite de vehicule "
            "(servere de flota, servere OEM, servere de update) pentru a obtine "
            "acces neautorizat, a manipula date sau a perturba servicii."
        ),
        exemple_amenintari=[
            "Abuz de privilegii de acces la serverele back-end",
            "Atac asupra serverelor din lantul de furnizori/terti conectati",
            "Intrerupere de serviciu (indisponibilitate server back-end)",
        ],
    ),
    R155Category(
        id="R155-C2",
        nume="Amenintari privind canalele de comunicatie ale vehiculului",
        descriere=(
            "Atacuri care vizeaza canalele de comunicatie folosite de vehicul "
            "(V2X, Bluetooth, Wi-Fi, celular, canale de diagnoza) pentru a "
            "intercepta, modifica sau injecta mesaje/date."
        ),
        exemple_amenintari=[
            "Interceptare/spoofing de mesaje pe canalele de comunicare",
            "Atac de tip man-in-the-middle pe legaturi wireless",
            "Injectare de mesaje pe magistrala interna (ex. CAN) via poarta de acces",
        ],
    ),
    R155Category(
        id="R155-C3",
        nume="Amenintari privind procedurile de actualizare (update)",
        descriere=(
            "Compromiterea proceselor de actualizare software/firmware "
            "(inclusiv OTA), inclusiv falsificarea sau blocarea update-urilor."
        ),
        exemple_amenintari=[
            "Livrare de update software compromis/nesemnat",
            "Blocarea/intreruperea procesului de update OTA",
            "Manipularea procedurii de update pentru a dezactiva functii de securitate",
        ],
    ),
    R155Category(
        id="R155-C4",
        nume="Amenintari privind actiuni umane neintentionate",
        descriere=(
            "Actiuni umane neintentionate (erori de configurare, inginerie "
            "sociala asupra personalului) care faciliteaza un atac cibernetic."
        ),
        exemple_amenintari=[
            "Configurare gresita a unui sistem expus la retea",
            "Personal victima a unei campanii de phishing/inginerie sociala",
            "Divulgare accidentala de credentiale sau chei de acces",
        ],
    ),
    R155Category(
        id="R155-C5",
        nume="Amenintari privind conectivitatea externa si conexiunile",
        descriere=(
            "Riscuri asociate conexiunilor externe ale vehiculului/sistemelor "
            "asociate (dispozitive aftermarket, porturi de diagnoza, servicii "
            "cloud conectate, aplicatii terte)."
        ),
        exemple_amenintari=[
            "Conectare de dispozitive neautorizate la portul de diagnoza (OBD)",
            "Exploatare a unei aplicatii/serviciu tert conectat la platforma vehiculului",
            "Acces neautorizat printr-un canal de conectivitate auxiliar",
        ],
    ),
    R155Category(
        id="R155-C6",
        nume="Amenintari privind manipularea datelor/codului",
        descriere=(
            "Manipularea directa a datelor sau a codului software din vehicul "
            "sau din sistemele asociate, inclusiv exploatarea de vulnerabilitati "
            "software cunoscute sau nepatch-uite."
        ),
        exemple_amenintari=[
            "Exploatare a unei vulnerabilitati software nepatch-uite",
            "Modificare neautorizata a datelor de configurare/calibrare",
            "Injectare de cod malitios in componente software ale vehiculului",
        ],
    ),
    R155Category(
        id="R155-C7",
        nume="Alte amenintari (control de securitate insuficient)",
        descriere=(
            "Categorie reziduala pentru vulnerabilitati potentiale generate de "
            "un control de securitate insuficient sau de proiectare/configurare "
            "necorespunzatoare, ne-acoperite explicit de celelalte categorii."
        ),
        exemple_amenintari=[
            "Lipsa segmentarii retelei intre sisteme critice si non-critice",
            "Absenta unui mecanism de detectie a intruziunilor (IDS) la nivel de vehicul/flota",
            "Politici de gestionare a cheilor criptografice insuficient de robuste",
        ],
    ),
]


def get_category_by_id(category_id: str) -> R155Category:
    """Returneaza categoria R155 dupa id, sau ridica ValueError daca nu exista."""
    for cat in R155_CATEGORIES:
        if cat.id == category_id:
            return cat
    raise ValueError(f"Categorie R155 necunoscuta: {category_id}")


def as_table_rows() -> List[dict]:
    """Reprezentare tabelara (list de dict) pentru afisare in Streamlit (st.dataframe)."""
    return [
        {
            "ID": cat.id,
            "Categorie": cat.nume,
            "Descriere": cat.descriere,
            "Exemple de amenintari": "; ".join(cat.exemple_amenintari),
        }
        for cat in R155_CATEGORIES
    ]
