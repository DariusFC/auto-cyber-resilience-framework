"""
modules/fair.py

Model cantitativ Open FAIR (Factor Analysis of Information Risk) simplificat:
Risc = Frecventa Evenimentelor de Pierdere (LEF) x Magnitudinea Pierderii (LM)

LEF = Frecventa Evenimentelor de Amenintare (TEF) x Vulnerabilitate (Vuln)
LM  = Pierdere Primara + (Frecventa Pierderii Secundare x Magnitudinea Pierderii Secundare)

Toate valorile numerice folosite ca implicite in acest modul sunt IPOTEZE
ILUSTRATIVE, in EUR, pentru un proiect POC academic — nu reprezinta pierderi
reale sau estimari validate financiar pentru Aumovio.

Simularea Monte Carlo esantioneaza distributii PERT (min/most-likely/max)
pentru fiecare factor, pentru a genera o distributie a pierderii anuale
asteptate (ALE - Annualized Loss Exposure).

Nota metodologica (simplificare Open FAIR asumata si declarata):
ALE = LEF x LM reprezinta pierderea anuala ASTEPTATA (medie), obtinuta ca
produs intre frecventa evenimentelor de pierdere si magnitudinea pierderii.
Pentru evenimente rare (LEF < 1), distributia ALE rezultata NU este
distributia pierderilor anuale efectiv realizate — aceasta din urma ar fi
zero-inflata (in majoritatea anilor pierderea reala este zero, iar in anii
cu eveniment pierderea este de ordinul magnitudinii). Aceasta simplificare
este specifica modelului Open FAIR folosit aici.
"""

from dataclasses import dataclass
from typing import Dict, Tuple
import math
import numpy as np


@dataclass
class PertParam:
    """Parametri pentru o distributie PERT (min, cel mai probabil, max)."""
    minim: float
    probabil: float
    maxim: float

    def validate(self) -> None:
        if not all(math.isfinite(v) for v in (self.minim, self.probabil, self.maxim)):
            raise ValueError("Parametrii PERT trebuie sa fie numere finite")
        if not (self.minim <= self.probabil <= self.maxim):
            raise ValueError(
                f"Parametri PERT invalizi: min={self.minim}, probabil={self.probabil}, max={self.maxim} "
                "(trebuie min <= probabil <= max)"
            )


@dataclass
class FairScenarioParams:
    """
    Parametrii unui scenariu Open FAIR.
    tef: Threat Event Frequency (evenimente de amenintare / an)
    vulnerabilitate: probabilitate ca evenimentul de amenintare sa devina eveniment de pierdere (0-1)
    pierdere_primara: PertParam in EUR (cost direct: raspuns incident, refacere, timp nefunctional)
    frecventa_pierdere_secundara: probabilitate ca un eveniment de pierdere sa genereze si pierdere secundara (0-1)
    pierdere_secundara: PertParam in EUR (amenzi reglementare, reputatie, pierdere clienti)
    """
    nume_scenariu: str
    tef: PertParam
    vulnerabilitate: PertParam
    pierdere_primara: PertParam
    frecventa_pierdere_secundara: PertParam
    pierdere_secundara: PertParam

    def validate(self) -> None:
        for p in (self.tef, self.vulnerabilitate, self.pierdere_primara,
                  self.frecventa_pierdere_secundara, self.pierdere_secundara):
            p.validate()
        for nume, p in (
            ("tef", self.tef),
            ("pierdere_primara", self.pierdere_primara),
            ("pierdere_secundara", self.pierdere_secundara),
        ):
            if p.minim < 0:
                raise ValueError(f"{nume} nu poate contine valori negative")
        for nume, p in (
            ("vulnerabilitate", self.vulnerabilitate),
            ("frecventa_pierdere_secundara", self.frecventa_pierdere_secundara),
        ):
            if p.minim < 0 or p.maxim > 1:
                raise ValueError(f"{nume} trebuie sa fie integral in intervalul [0, 1]")


def _sample_pert(param: PertParam, size: int, rng: np.random.Generator, lam: float = 4.0) -> np.ndarray:
    """
    Esantioneaza o distributie PERT (aproximare Beta) folosind min/probabil/max.
    lam = 4.0 este parametrul standard de forma folosit in modelarea PERT.
    """
    minim, probabil, maxim = param.minim, param.probabil, param.maxim
    if maxim == minim:
        return np.full(size, minim)
    alpha = 1 + lam * (probabil - minim) / (maxim - minim)
    beta = 1 + lam * (maxim - probabil) / (maxim - minim)
    sample = rng.beta(alpha, beta, size=size)
    return minim + sample * (maxim - minim)


def run_monte_carlo(
    params: FairScenarioParams,
    iterations: int = 10000,
    seed: int = 42,
) -> Dict[str, np.ndarray]:
    """
    Ruleaza simularea Monte Carlo Open FAIR pentru un scenariu dat.
    Returneaza un dict cu array-uri numpy: 'lef', 'pierdere_primara', 'pierdere_secundara_efectiva',
    'magnitudine_pierdere', 'ale' (Annualized Loss Exposure, in EUR).
    """
    params.validate()
    if isinstance(iterations, bool) or not isinstance(iterations, int) or iterations <= 0:
        raise ValueError("iterations trebuie sa fie un numar intreg pozitiv")
    rng = np.random.default_rng(seed)

    tef_samples = _sample_pert(params.tef, iterations, rng)
    vuln_samples = np.clip(_sample_pert(params.vulnerabilitate, iterations, rng), 0.0, 1.0)
    lef_samples = tef_samples * vuln_samples

    primary_loss_samples = _sample_pert(params.pierdere_primara, iterations, rng)

    freq_secondary_samples = np.clip(
        _sample_pert(params.frecventa_pierdere_secundara, iterations, rng), 0.0, 1.0
    )
    secondary_loss_samples = _sample_pert(params.pierdere_secundara, iterations, rng)
    # Pierderea secundara se materializeaza doar in fractiunea de cazuri data de frecventa ei
    secondary_occurs = rng.random(iterations) < freq_secondary_samples
    effective_secondary_loss = np.where(secondary_occurs, secondary_loss_samples, 0.0)

    loss_magnitude_samples = primary_loss_samples + effective_secondary_loss
    ale_samples = lef_samples * loss_magnitude_samples

    return {
        "lef": lef_samples,
        "pierdere_primara": primary_loss_samples,
        "pierdere_secundara_efectiva": effective_secondary_loss,
        "magnitudine_pierdere": loss_magnitude_samples,
        "ale": ale_samples,
    }


def summarize_results(results: Dict[str, np.ndarray]) -> Dict[str, float]:
    """
    Calculeaza statistici sumare (medie, mediana, percentile) pentru ALE,
    pornind exclusiv din esantioanele simularii (nicio valoare hardcodata).
    """
    ale = results["ale"]
    return {
        "ale_mediu": float(np.mean(ale)),
        "ale_mediana": float(np.median(ale)),
        "ale_p10": float(np.percentile(ale, 10)),
        "ale_p50": float(np.percentile(ale, 50)),
        "ale_p90": float(np.percentile(ale, 90)),
        "ale_p95": float(np.percentile(ale, 95)),
        "lef_mediu": float(np.mean(results["lef"])),
        "magnitudine_medie": float(np.mean(results["magnitudine_pierdere"])),
    }


def default_scenario_params() -> FairScenarioParams:
    """
    Set de parametri implicit, generic, ilustrativ (nu un scenariu specific),
    util ca punct de plecare in UI inainte ca utilizatorul sa ajusteze valorile.
    """
    return FairScenarioParams(
        nume_scenariu="Scenariu generic ilustrativ",
        tef=PertParam(minim=0.2, probabil=1.0, maxim=3.0),
        vulnerabilitate=PertParam(minim=0.05, probabil=0.2, maxim=0.5),
        pierdere_primara=PertParam(minim=50_000, probabil=250_000, maxim=1_000_000),
        frecventa_pierdere_secundara=PertParam(minim=0.1, probabil=0.3, maxim=0.6),
        pierdere_secundara=PertParam(minim=20_000, probabil=150_000, maxim=800_000),
    )
