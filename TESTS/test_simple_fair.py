"""
TESTS/test_simple_fair.py

Teste unitare pentru cuantificarea financiara simplificata (modules/simple_fair.py).

Acopera:
- calculeaza_expunere_pierdere: valori cunoscute, cazuri limita (probabilitate 0,
  impact 0), validarea limitelor (probabilitate in [0,1], impact >= 0);
- presetari_ilustrative: presetarile sunt derivate corect (nu hardcodate arbitrar)
  din parametrii "probabil" ai scenariilor existente din modules/scenarios.py si
  din modules.fair.default_scenario_params().

Toate valorile numerice sunt ILUSTRATIVE (POC academic).
"""

import pytest

from modules.simple_fair import calculeaza_expunere_pierdere, presetari_ilustrative
from modules import scenarios
from modules.fair import default_scenario_params


def test_calcul_valori_cunoscute():
    assert calculeaza_expunere_pierdere(0.5, 1_000_000) == 500_000
    assert calculeaza_expunere_pierdere(0.2, 4_200_000) == pytest.approx(840_000)
    assert calculeaza_expunere_pierdere(1.0, 250_000) == 250_000


def test_calcul_edge_case_probabilitate_zero():
    assert calculeaza_expunere_pierdere(0.0, 5_000_000) == 0.0


def test_calcul_edge_case_impact_zero():
    assert calculeaza_expunere_pierdere(0.7, 0.0) == 0.0


def test_calcul_probabilitate_unu_si_impact_zero():
    assert calculeaza_expunere_pierdere(1.0, 0.0) == 0.0


def test_calcul_respinge_probabilitate_in_afara_intervalului():
    with pytest.raises(ValueError):
        calculeaza_expunere_pierdere(-0.1, 1000)
    with pytest.raises(ValueError):
        calculeaza_expunere_pierdere(1.1, 1000)


def test_calcul_respinge_impact_negativ():
    with pytest.raises(ValueError):
        calculeaza_expunere_pierdere(0.5, -1)


def test_presetari_contin_scenariile_din_biblioteca():
    presetari = presetari_ilustrative()
    for nume in scenarios.SCENARIO_LIBRARY.keys():
        assert nume in presetari
    assert "Generic ilustrativ (punct de plecare)" in presetari


def test_presetare_ransomware_derivata_corect():
    presetari = presetari_ilustrative()
    nume_ransomware = "Ransomware tip Continental 2022 (ilustrativ)"
    p_fair = scenarios.scenario_ransomware_continental_style()

    prob_asteptata = min(1.0, max(0.0, p_fair.tef.probabil * p_fair.vulnerabilitate.probabil))
    impact_asteptat = (
        p_fair.pierdere_primara.probabil
        + p_fair.frecventa_pierdere_secundara.probabil * p_fair.pierdere_secundara.probabil
    )

    presetare = presetari[nume_ransomware]
    assert presetare.probabilitate_anuala == pytest.approx(prob_asteptata)
    assert presetare.impact_eur == pytest.approx(impact_asteptat)


def test_presetare_fairnet_derivata_corect():
    presetari = presetari_ilustrative()
    nume_fairnet = "Compromitere chei criptografice Fairnet On-Premise (ilustrativ)"
    p_fair = scenarios.scenario_fairnet_key_compromise()

    prob_asteptata = min(1.0, max(0.0, p_fair.tef.probabil * p_fair.vulnerabilitate.probabil))
    impact_asteptat = (
        p_fair.pierdere_primara.probabil
        + p_fair.frecventa_pierdere_secundara.probabil * p_fair.pierdere_secundara.probabil
    )

    presetare = presetari[nume_fairnet]
    assert presetare.probabilitate_anuala == pytest.approx(prob_asteptata)
    assert presetare.impact_eur == pytest.approx(impact_asteptat)


def test_presetare_generica_derivata_din_default_scenario_params():
    presetari = presetari_ilustrative()
    p_fair = default_scenario_params()

    prob_asteptata = min(1.0, max(0.0, p_fair.tef.probabil * p_fair.vulnerabilitate.probabil))
    impact_asteptat = (
        p_fair.pierdere_primara.probabil
        + p_fair.frecventa_pierdere_secundara.probabil * p_fair.pierdere_secundara.probabil
    )

    presetare = presetari["Generic ilustrativ (punct de plecare)"]
    assert presetare.probabilitate_anuala == pytest.approx(prob_asteptata)
    assert presetare.impact_eur == pytest.approx(impact_asteptat)


def test_toate_presetarile_respecta_limitele():
    presetari = presetari_ilustrative()
    for presetare in presetari.values():
        assert 0.0 <= presetare.probabilitate_anuala <= 1.0
        assert presetare.impact_eur >= 0.0
        # trebuie sa se poata folosi direct in functia de calcul, fara ValueError
        calculeaza_expunere_pierdere(presetare.probabilitate_anuala, presetare.impact_eur)
