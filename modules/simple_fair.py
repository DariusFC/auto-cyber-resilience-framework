"""
modules/simple_fair.py

Cuantificare financiara SIMPLIFICATA a riscului cibernetic ("Open FAIR usor"),
pentru audiente non-tehnice (management/CEO).

ATENTIE — diferenta fata de modelul complet din modules/fair.py:
Modulul modules/fair.py implementeaza simularea Monte Carlo Open FAIR, cu
esantionare din distributii PERT (min/cel mai probabil/max) pentru fiecare
factor (TEF, Vulnerabilitate, Pierdere primara, Frecventa/Magnitudine pierdere
secundara), producand o DISTRIBUTIE a pierderii anuale asteptate (ALE), cu
medie, mediana si percentile.

Acest modul NU face nimic din toate acestea. Este o APROXIMARE LINIARA,
pedagogica, pentru accesibilitate:

    Loss Exposure = probabilitate_anuala x impact_eur

O singura inmultire, deterministic, fara distributii, fara esantionare,
fara statistica. Rezultatul NU este un "Open FAIR oficial" si nu trebuie
prezentat ca atare — este etichetat explicit in interfata drept
"Cuantificare simplificata (estimare orientativa)".

Motivatie: pentru un manager non-tehnic, o simulare Monte Carlo cu PERT si
percentile poate fi greu de interpretat instant. Acest modul ofera un numar
unic, imediat, usor de comunicat — cu costul explicit al pierderii de
nuanta statistica (nu capteaza variabilitatea, incertitudinea sau cozile
distributiei, asa cum face modelul complet din modules/fair.py).
"""

from dataclasses import dataclass
import math
from typing import Dict

from modules import scenarios


def calculeaza_expunere_pierdere(probabilitate_anuala: float, impact_eur: float) -> float:
    """
    Loss Exposure anualizat simplu = probabilitate_anuala x impact_eur.

    NU este Monte Carlo, NU este o distributie PERT — este o simpla
    inmultire (aproximare liniara a expunerii anuale asteptate), documentata
    explicit ca simplificare pedagogica fata de modelul Open FAIR complet
    din modules/fair.py (care esantioneaza distributii si produce o
    distributie a ALE, nu un singur numar determinist).

    Args:
        probabilitate_anuala: probabilitate ca evenimentul de pierdere sa se
            produca intr-un an, in intervalul [0, 1].
        impact_eur: impactul financiar estimat al unui eveniment de pierdere,
            in EUR, >= 0.

    Raises:
        ValueError: daca probabilitate_anuala nu este in [0, 1] sau
            impact_eur este negativ.
    """
    if not (0.0 <= probabilitate_anuala <= 1.0):
        raise ValueError(
            f"probabilitate_anuala trebuie sa fie in intervalul [0, 1], primit: {probabilitate_anuala}"
        )
    if impact_eur < 0:
        raise ValueError(f"impact_eur trebuie sa fie >= 0, primit: {impact_eur}")
    return probabilitate_anuala * impact_eur


@dataclass
class PresetareSimpla:
    """O presetare ilustrativa pentru tab-ul de cuantificare simplificata."""
    nume: str
    probabilitate_anuala: float
    impact_eur: float
    nota_derivare: str


def _deriva_presetare_din_scenariu(nume_scenariu: str, factory) -> PresetareSimpla:
    """
    Deriva o presetare simpla (probabilitate, impact) dintr-un scenariu FAIR
    complet existent in modules/scenarios.py, folosind exclusiv valorile
    "cel mai probabil" (probabil) ale parametrilor PERT deja definiti acolo
    — nu se inventeaza cifre noi.

    Formula de derivare:
        lef_punctual = tef.probabil x vulnerabilitate.probabil
        probabilitate_anuala = 1 - exp(-lef_punctual)
            (conversie explicita a frecventei anuale LEF in probabilitatea de
            cel putin un eveniment/an, sub ipoteza unui proces Poisson)
        impact_eur = pierdere_primara.probabil +
            frecventa_pierdere_secundara.probabil x pierdere_secundara.probabil
            (echivalentul punctual al Magnitudinii Pierderii (LM) din modelul
            complet: pierdere primara + pierdere secundara ponderata de
            frecventa ei)
    """
    p = factory()
    lef_punctual = max(0.0, p.tef.probabil * p.vulnerabilitate.probabil)
    probabilitate_anuala = -math.expm1(-lef_punctual)
    impact_eur = p.pierdere_primara.probabil + p.frecventa_pierdere_secundara.probabil * p.pierdere_secundara.probabil
    nota = (
        f"LEF_punctual = tef.probabil[{p.tef.probabil}] x "
        f"vulnerabilitate.probabil[{p.vulnerabilitate.probabil}]; "
        "probabilitate_anuala = 1 - exp(-LEF_punctual), sub ipoteza Poisson; "
        f"impact_eur = pierdere_primara.probabil[{p.pierdere_primara.probabil:,.0f}] + "
        f"frecventa_pierdere_secundara.probabil[{p.frecventa_pierdere_secundara.probabil}] x "
        f"pierdere_secundara.probabil[{p.pierdere_secundara.probabil:,.0f}] "
        f"(valori preluate din scenariul FAIR existent: {nume_scenariu})"
    )
    return PresetareSimpla(
        nume=nume_scenariu,
        probabilitate_anuala=probabilitate_anuala,
        impact_eur=impact_eur,
        nota_derivare=nota,
    )


def presetari_ilustrative() -> Dict[str, PresetareSimpla]:
    """
    Ofera 2-3 presetari ilustrative, derivate transparent din scenariile FAIR
    deja definite in modules/scenarios.py (ransomware, compromitere chei
    Fairnet), plus un punct de plecare generic derivat din
    modules.fair.default_scenario_params().

    Nicio cifra nu este inventata aici — toate provin din parametrii PERT
    "probabil" deja documentati si folositi de modelul Open FAIR complet.
    """
    from modules.fair import default_scenario_params

    presetari = {
        nume: _deriva_presetare_din_scenariu(nume, factory)
        for nume, factory in scenarios.SCENARIO_LIBRARY.items()
    }
    presetari["Generic ilustrativ (punct de plecare)"] = _deriva_presetare_din_scenariu(
        "Generic ilustrativ (punct de plecare)", default_scenario_params
    )
    return presetari
