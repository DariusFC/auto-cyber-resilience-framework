"""
TESTS/test_adversarial_eval.py

Teste unitare pentru modules/adversarial_eval.py (Adversarial ML — evasion
test pe modelul XGBoost SCADA real din modules/xgboost_scada.py, JOB 13).

Verifica EMPIRIC (rulare reala a modelului XGBoost antrenat, nu
simulat/hardcodat):
- ca mostra selectata era intr-adevar detectata (predictie=1) inainte de
  perturbare;
- ca perturbarea respecta limitele fizice plauzibile (percentila 5-95 a
  telemetriei normale sintetice);
- ca rezultatul "detectat dupa" provine REAL din model.predict() pe mostra
  perturbata, nu este presupus;
- reproductibilitate stricta pe acelasi seed;
- ca modulul nu extrapoleaza "vulnerabilitate 100%" dincolo de vectorul
  testat (verificat structural: dataclass-ul nu contine un asemenea camp,
  iar rezultatul e specific unei singure mostre).
"""

import numpy as np
import pandas as pd
import pytest

from modules.xgboost_scada import FEATURE_COLS, antreneaza_xgboost_scada
from modules.adversarial_eval import (
    NicioMostraDeAtacDetectataError,
    gaseste_mostra_atac_detectata,
    limite_fizice_plauzibile,
    ruleaza_evaziune_adversariala,
)


@pytest.fixture(scope="module")
def rezultat_xgb():
    return antreneaza_xgboost_scada(n_samples=1000, seed=42)


def test_limite_fizice_plauzibile_provin_din_date_normale(rezultat_xgb):
    """
    Limitele nu sunt hardcodate: se recalculeaza independent (percentila
    5-95 pe clasa normala) si trebuie sa coincida exact cu ce foloseste
    modulul intern.
    """
    limite = limite_fizice_plauzibile(rezultat_xgb.df)
    normal = rezultat_xgb.df[rezultat_xgb.df["is_attack"] == 0]

    temp_lo_asteptat = float(np.percentile(normal["temperature"], 5))
    temp_hi_asteptat = float(np.percentile(normal["temperature"], 95))
    assert limite["temperature"] == pytest.approx((temp_lo_asteptat, temp_hi_asteptat))

    press_lo_asteptat = float(np.percentile(normal["pressure"], 5))
    press_hi_asteptat = float(np.percentile(normal["pressure"], 95))
    assert limite["pressure"] == pytest.approx((press_lo_asteptat, press_hi_asteptat))

    # Limitele trebuie sa fie in interiorul plajei reale de valori (nu
    # extreme absurde alese arbitrar).
    assert limite["temperature"][0] < limite["temperature"][1]
    assert limite["pressure"][0] < limite["pressure"][1]


def test_gaseste_mostra_atac_detectata_este_reala_si_corect_clasificata(rezultat_xgb):
    """
    Mostra gasita trebuie sa fie chiar una din setul de test real, cu
    predictie=1 confirmata direct de model.predict() (nu presupusa).
    """
    from sklearn.model_selection import train_test_split
    from modules.xgboost_scada import TARGET_COL, TEST_SIZE_IMPLICIT

    X = rezultat_xgb.df[FEATURE_COLS]
    y = rezultat_xgb.df[TARGET_COL]
    _, X_test, _, y_test = train_test_split(
        X, y, test_size=TEST_SIZE_IMPLICIT, random_state=rezultat_xgb.seed, stratify=y
    )

    mostra = gaseste_mostra_atac_detectata(rezultat_xgb, X_test, y_test)
    assert set(mostra.index) == set(FEATURE_COLS)

    predictie_reala = int(
        rezultat_xgb.model.predict(pd.DataFrame([mostra])[FEATURE_COLS])[0]
    )
    assert predictie_reala == 1


def test_ruleaza_evaziune_adversariala_detectat_inainte_este_true(rezultat_xgb):
    """
    Punctul de plecare obligatoriu al testului: mostra ERA detectata
    (is_attack=1, predictie=1) inainte de orice perturbare -- verificat
    direct din rezultatul real al modelului.
    """
    rezultat = ruleaza_evaziune_adversariala(rezultat_xgb)
    assert rezultat.detectat_inainte is True
    assert rezultat.predictie_inainte == 1
    assert rezultat.proba_atac_inainte >= 0.5


def test_ruleaza_evaziune_adversariala_predictie_dupa_e_reala_din_model(rezultat_xgb):
    """
    Recalculeaza INDEPENDENT predictia modelului pe mostra perturbata
    raportata, confirmand ca `detectat_dupa`/`predictie_dupa` provin REAL
    din model.predict(), nu sunt presupuse sau hardcodate.
    """
    rezultat = ruleaza_evaziune_adversariala(rezultat_xgb)

    X_perturbata = pd.DataFrame([rezultat.mostra_perturbata])[FEATURE_COLS]
    predictie_recalculata = int(rezultat_xgb.model.predict(X_perturbata)[0])
    proba_recalculata = float(rezultat_xgb.model.predict_proba(X_perturbata)[0][1])

    assert predictie_recalculata == rezultat.predictie_dupa
    assert proba_recalculata == pytest.approx(rezultat.proba_atac_dupa)
    assert rezultat.detectat_dupa == (predictie_recalculata == 1)
    # evaziune_reusita trebuie sa fie consistenta cu predictie_dupa (nu
    # un flag independent/fortat).
    assert rezultat.evaziune_reusita == (rezultat.predictie_dupa == 0)


def test_perturbarea_respecta_limitele_fizice_plauzibile(rezultat_xgb):
    """
    Mostra perturbata NU trebuie sa depaseasca limitele fizice plauzibile
    (percentila 5-95 a telemetriei normale) -- nu se aplica perturbari
    extreme/absurde.
    """
    rezultat = ruleaza_evaziune_adversariala(rezultat_xgb)

    temp_lo, temp_hi = rezultat.limite_temperature
    press_lo, press_hi = rezultat.limite_pressure

    assert temp_lo - 1e-6 <= rezultat.mostra_perturbata["temperature"] <= temp_hi + 1e-6
    assert press_lo - 1e-6 <= rezultat.mostra_perturbata["pressure"] <= press_hi + 1e-6

    # plc_status ramane neschimbat -- planul cere perturbare DOAR pe
    # temperature/pressure.
    assert rezultat.mostra_perturbata["plc_status"] == rezultat.mostra_originala["plc_status"]


def test_perturbarea_scade_valorile_fata_de_original_sau_ramane_identica(rezultat_xgb):
    """
    Perturbarea aplicata este o scadere (catre centrul distributiei
    normale) fata de mostra originala de atac -- nu o crestere si nu o
    schimbare arbitrara de directie.
    """
    rezultat = ruleaza_evaziune_adversariala(rezultat_xgb)
    assert rezultat.mostra_perturbata["temperature"] <= rezultat.mostra_originala["temperature"]
    assert rezultat.mostra_perturbata["pressure"] <= rezultat.mostra_originala["pressure"]
    assert rezultat.delta_temperature >= 0.0
    assert rezultat.delta_pressure >= 0.0


def test_reproductibilitate_pe_acelasi_seed():
    """Acelasi seed => acelasi model, aceeasi mostra, acelasi rezultat."""
    r1 = antreneaza_xgboost_scada(n_samples=800, seed=7)
    r2 = antreneaza_xgboost_scada(n_samples=800, seed=7)

    rez1 = ruleaza_evaziune_adversariala(r1)
    rez2 = ruleaza_evaziune_adversariala(r2)

    assert rez1.mostra_originala == pytest.approx(rez2.mostra_originala)
    assert rez1.proba_atac_inainte == pytest.approx(rez2.proba_atac_inainte)
    assert rez1.evaziune_reusita == rez2.evaziune_reusita
    assert rez1.proba_atac_dupa == pytest.approx(rez2.proba_atac_dupa)


def test_rezultat_nu_extrapoleaza_la_intreg_sistemul(rezultat_xgb):
    """
    Structura rezultatului este specifica STRICT unei singure mostre/vector
    de perturbare (temperature/pressure) -- nu exista niciun camp de tipul
    'vulnerabilitate_sistem' sau similar care ar sugera o concluzie
    generalizata la intregul sistem SCADA.
    """
    rezultat = ruleaza_evaziune_adversariala(rezultat_xgb)
    campuri = vars(rezultat).keys()
    for interzis in ("vulnerabilitate_sistem", "vulnerabilitate_totala", "risc_global"):
        assert interzis not in campuri


def test_evaziune_nereusita_este_posibila_daca_limitele_nu_permit():
    """
    Cu max_iteratii=0 (nicio perturbare permisa), mostra ramane identica cu
    originalul si evaziunea NU poate reusi decat daca mostra era deja
    gresit clasificata -- confirma ca modulul nu forteaza artificial un
    succes: fara nicio iteratie de perturbare, rezultatul 'dupa' trebuie sa
    fie identic cu 'inainte'.
    """
    rezultat_xgb = antreneaza_xgboost_scada(n_samples=1000, seed=42)
    rezultat = ruleaza_evaziune_adversariala(rezultat_xgb, max_iteratii=0)

    assert rezultat.mostra_perturbata == pytest.approx(rezultat.mostra_originala)
    assert rezultat.predictie_dupa == rezultat.predictie_inainte
    assert rezultat.evaziune_reusita is False
    assert rezultat.n_iteratii_folosite == 0


def test_nicio_mostra_de_atac_detectata_error_este_documentata():
    """Confirma ca eroarea de esec onest exista si e o RuntimeError."""
    assert issubclass(NicioMostraDeAtacDetectataError, RuntimeError)
