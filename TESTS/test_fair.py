"""
TESTS/test_fair.py

Teste unitare pentru modelul Open FAIR (modules/fair.py).

Acopera:
- distributia PERT (_sample_pert): convergenta mediei empirice la media analitica
  PERT (min + 4*probabil + max) / 6, cazul limita max == min, validarea parametrilor;
- simularea Monte Carlo: convergenta mediei ALE la valoarea analitica E[LEF] * E[LM],
  pozitivitatea esantioanelor (ALE >= 0, LEF >= 0) si reproductibilitatea pe acelasi seed.

Toate valorile numerice sunt ILUSTRATIVE (POC academic).
"""

import numpy as np
import pytest

from modules.fair import (
    PertParam,
    FairScenarioParams,
    _sample_pert,
    run_monte_carlo,
)
from modules import scenarios


def _media_pert_analitica(p: PertParam) -> float:
    """Media analitica a distributiei PERT: (min + 4*probabil + max) / 6."""
    return (p.minim + 4.0 * p.probabil + p.maxim) / 6.0


def test_sample_pert_media_converge_la_media_analitica():
    # Media empirica a esantioanelor PERT trebuie sa convearga la media analitica.
    rng = np.random.default_rng(123)
    p = PertParam(minim=10.0, probabil=40.0, maxim=100.0)
    esantioane = _sample_pert(p, size=500_000, rng=rng)
    media_empirica = float(np.mean(esantioane))
    media_analitica = _media_pert_analitica(p)
    assert media_analitica == pytest.approx(45.0)  # (10 + 160 + 100) / 6
    # Toleranta relativa stransa data fiind dimensiunea mare a esantionului.
    assert media_empirica == pytest.approx(media_analitica, rel=0.01)


def test_sample_pert_limita_max_egal_min_returneaza_constanta():
    rng = np.random.default_rng(7)
    p = PertParam(minim=25.0, probabil=25.0, maxim=25.0)
    esantioane = _sample_pert(p, size=1000, rng=rng)
    assert esantioane.shape == (1000,)
    assert np.all(esantioane == 25.0)


def test_pertparam_validate_ridica_eroare_pe_ordine_invalida():
    # min > probabil este invalid.
    with pytest.raises(ValueError):
        PertParam(minim=5.0, probabil=3.0, maxim=10.0).validate()
    # probabil > max este invalid.
    with pytest.raises(ValueError):
        PertParam(minim=1.0, probabil=8.0, maxim=6.0).validate()


def test_pertparam_validate_accepta_ordine_valida():
    # Un set valid nu trebuie sa ridice exceptie.
    PertParam(minim=1.0, probabil=4.0, maxim=10.0).validate()


@pytest.mark.parametrize("valoare", [np.nan, np.inf, -np.inf])
def test_pertparam_respinge_valori_nefinite(valoare):
    with pytest.raises(ValueError, match="finite"):
        PertParam(minim=0.0, probabil=valoare, maxim=1.0).validate()


def _ale_analitic(params: FairScenarioParams) -> float:
    """
    ALE asteptat analitic = E[LEF] * E[LM], deoarece LEF si LM sunt esantionate
    independent in simulare.
    E[LEF] = E[TEF] * E[Vuln]
    E[LM]  = E[pierdere_primara] + E[frecventa_secundara] * E[pierdere_secundara]
    (parametrii scenariilor sunt in [0,1] pentru factorii de probabilitate, deci
    limitarea prin clip nu modifica media).
    """
    e_lef = _media_pert_analitica(params.tef) * _media_pert_analitica(params.vulnerabilitate)
    e_lm = (
        _media_pert_analitica(params.pierdere_primara)
        + _media_pert_analitica(params.frecventa_pierdere_secundara)
        * _media_pert_analitica(params.pierdere_secundara)
    )
    return e_lef * e_lm


@pytest.mark.parametrize("factory", list(scenarios.SCENARIO_LIBRARY.values()))
def test_media_ale_converge_la_valoarea_analitica(factory):
    params = factory()
    rezultate = run_monte_carlo(params, iterations=400_000, seed=2024)
    media_mc = float(np.mean(rezultate["ale"]))
    tinta = _ale_analitic(params)
    # Toleranta relativa ~2% (Monte Carlo cu numar mare de iteratii).
    assert media_mc == pytest.approx(tinta, rel=0.02)


@pytest.mark.parametrize("factory", list(scenarios.SCENARIO_LIBRARY.values()))
def test_esantioane_nenegative(factory):
    params = factory()
    rezultate = run_monte_carlo(params, iterations=20_000, seed=11)
    assert np.all(rezultate["ale"] >= 0.0)
    assert np.all(rezultate["lef"] >= 0.0)


def test_reproductibilitate_acelasi_seed():
    params = scenarios.scenario_ransomware_continental_style()
    r1 = run_monte_carlo(params, iterations=5000, seed=99)
    r2 = run_monte_carlo(params, iterations=5000, seed=99)
    for cheie in ("lef", "ale", "magnitudine_pierdere"):
        assert np.array_equal(r1[cheie], r2[cheie])


def test_seed_diferit_da_rezultat_diferit():
    params = scenarios.scenario_ransomware_continental_style()
    r1 = run_monte_carlo(params, iterations=5000, seed=1)
    r2 = run_monte_carlo(params, iterations=5000, seed=2)
    assert not np.array_equal(r1["ale"], r2["ale"])


@pytest.mark.parametrize("iterations", [0, -1, 1.5, True])
def test_run_monte_carlo_respinge_iterations_invalid(iterations):
    with pytest.raises(ValueError, match="iterations"):
        run_monte_carlo(scenarios.scenario_ransomware_continental_style(), iterations=iterations)


def test_scenariu_respinge_probabilitati_in_afara_intervalului():
    params = scenarios.scenario_ransomware_continental_style()
    params.vulnerabilitate = PertParam(0.1, 0.5, 1.1)
    with pytest.raises(ValueError, match="vulnerabilitate"):
        params.validate()


def test_scenariu_respinge_pierderi_negative():
    params = scenarios.scenario_ransomware_continental_style()
    params.pierdere_primara = PertParam(-1.0, 10.0, 20.0)
    with pytest.raises(ValueError, match="pierdere_primara"):
        params.validate()
