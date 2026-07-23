"""
TESTS/test_xgboost_scada.py

Teste unitare pentru modules/xgboost_scada.py (XGBoost SCADA/ICS).

Verifica:
- generarea dataset-ului sintetic (dimensiune, coloane, dezechilibru de clasa);
- antrenarea REALA a XGBClassifier (fit efectiv);
- ca F1-score este CALCULAT din predictiile reale ale modelului pe setul de
  test, recalculat INDEPENDENT in acest test (nu doar preluat din modul);
- ca scale_pos_weight NU este hardcodat, ci calculat din datele de antrenare
  (nr. negative / nr. pozitive);
- ca feature importance provine REAL din model.feature_importances_ (nenul,
  suma pozitiva, un vector cu exact cele 3 feature-uri asteptate);
- reproductibilitate stricta pe acelasi seed;
- corelarea cu T0828/T0831 (MITRE ATT&CK for ICS) este prezenta si provine
  STRICT din modules/attack_mapping.py (import direct, fara retipare de ID-uri).
"""

import numpy as np
import pandas as pd
import pytest
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.utils.validation import check_is_fitted
from xgboost import XGBClassifier

from modules import attack_mapping
from modules.xgboost_scada import (
    FEATURE_COLS,
    TARGET_COL,
    antreneaza_xgboost_scada,
    coreleaza_cu_attack_ics,
    genereaza_dataset_scada,
    predicteaza_mostra,
)


def test_genereaza_dataset_scada_dimensiune_si_coloane():
    df = genereaza_dataset_scada(n_samples=200, seed=1)
    assert len(df) == 200
    assert set(["temperature", "pressure", "plc_status", "is_attack"]).issubset(df.columns)
    assert set(df["is_attack"].unique()) <= {0, 1}
    assert set(df["plc_status"].unique()) <= {0, 1}


def test_genereaza_dataset_scada_reproductibil():
    df1 = genereaza_dataset_scada(n_samples=300, seed=5)
    df2 = genereaza_dataset_scada(n_samples=300, seed=5)
    pd.testing.assert_frame_equal(df1, df2)


def test_genereaza_dataset_scada_dezechilibrat():
    """Confirma dezechilibrul de clasa ~70/30 (nu perfect echilibrat)."""
    df = genereaza_dataset_scada(n_samples=2000, seed=42)
    proportie_atac = df["is_attack"].mean()
    assert 0.15 < proportie_atac < 0.45


def test_antreneaza_xgboost_scada_model_real_fitted():
    rezultat = antreneaza_xgboost_scada(n_samples=1000, seed=42)
    check_is_fitted(rezultat.model)
    assert isinstance(rezultat.model, XGBClassifier)
    assert 0.0 <= rezultat.f1 <= 1.0


def test_scale_pos_weight_calculat_nu_hardcodat():
    """
    Recalculeaza independent scale_pos_weight din datele de antrenare
    (acelasi split, acelasi seed => determinist) si confirma egalitatea
    exacta cu valoarea returnata de antreneaza_xgboost_scada.
    """
    rezultat = antreneaza_xgboost_scada(n_samples=1000, seed=42)

    df = genereaza_dataset_scada(n_samples=1000, seed=42)
    X = df[FEATURE_COLS]
    y = df[TARGET_COL]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    n_pozitive = int((y_train == 1).sum())
    n_negative = int((y_train == 0).sum())
    scale_pos_weight_asteptat = n_negative / n_pozitive

    assert rezultat.scale_pos_weight == pytest.approx(scale_pos_weight_asteptat)
    assert rezultat.n_pozitive_train == n_pozitive
    assert rezultat.n_negative_train == n_negative
    # Nu e valoare hardcodata gen 1.0 sau 2.33 pe ghicite -- trebuie sa
    # reflecte dezechilibrul real ~70/30 (deci semnificativ diferit de 1.0).
    assert rezultat.scale_pos_weight != 1.0


def test_f1_recalculat_independent_de_test():
    """
    Reantreneaza cu exact aceiasi parametri (acelasi seed => deterministe)
    si recalculeaza F1 direct cu sklearn.metrics.f1_score, confirmand ca
    valoarea din modul NU este hardcodata, ci provine din predictiile reale.
    """
    rezultat = antreneaza_xgboost_scada(n_samples=1000, seed=42)

    df = genereaza_dataset_scada(n_samples=1000, seed=42)
    X = df[FEATURE_COLS]
    y = df[TARGET_COL]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    n_pozitive = int((y_train == 1).sum())
    n_negative = int((y_train == 0).sum())
    scale_pos_weight = n_negative / n_pozitive

    model = XGBClassifier(
        n_estimators=100, random_state=42, scale_pos_weight=scale_pos_weight, eval_metric="logloss"
    )
    model.fit(X_train, y_train)
    predictii = model.predict(X_test)
    f1_asteptat = float(f1_score(y_test, predictii))

    assert rezultat.f1 == pytest.approx(f1_asteptat)


def test_feature_importance_reala_nenula():
    rezultat = antreneaza_xgboost_scada(n_samples=1000, seed=42)
    assert set(rezultat.feature_importances.index) == set(FEATURE_COLS)
    assert (rezultat.feature_importances >= 0).all()
    assert rezultat.feature_importances.sum() > 0.0
    # cel putin un feature are importanta strict pozitiva (modelul chiar
    # invata ceva, nu e un model degenerat)
    assert (rezultat.feature_importances > 0).any()


def test_antreneaza_xgboost_scada_reproductibil_pe_acelasi_seed():
    r1 = antreneaza_xgboost_scada(n_samples=500, seed=10)
    r2 = antreneaza_xgboost_scada(n_samples=500, seed=10)
    assert r1.f1 == pytest.approx(r2.f1)
    assert r1.scale_pos_weight == pytest.approx(r2.scale_pos_weight)
    np.testing.assert_allclose(
        r1.feature_importances.values, r2.feature_importances.values
    )


def test_predicteaza_mostra_valori_extreme_plauzibile():
    """
    Predictie reala pe o mostra clar in afara plajei normale (temperatura
    si presiune foarte ridicate, plc_status anormal) -- nu se asuma
    rezultatul exact (modelul e antrenat pe date sintetice, nu se garanteaza
    100% acuratete), doar ca predictia e un intreg valid din {0, 1}.
    """
    rezultat = antreneaza_xgboost_scada(n_samples=1000, seed=42)
    predictie = predicteaza_mostra(
        rezultat.model, temperature=120.0, pressure=70.0, plc_status=1
    )
    assert predictie in (0, 1)


def test_coreleaza_cu_attack_ics_provine_din_attack_mapping():
    """
    Corelarea T0828/T0831 trebuie sa provina STRICT din
    modules/attack_mapping.py (import direct), nu retipărire de ID-uri noi.
    """
    corelari = coreleaza_cu_attack_ics()
    assert len(corelari) == 2

    ids_r155 = {m.id_r155 for m in corelari}
    assert ids_r155 == {"R155-C1", "R155-C6"}

    tehnici_ics = {m.attack_ics for m in corelari}
    assert any("T0828" in t for t in tehnici_ics)
    assert any("T0831" in t for t in tehnici_ics)

    # Fiecare intrare returnata trebuie sa fie identica (acelasi obiect de
    # date) cu cea din tabelul oficial attack_mapping.ATTACK_MAPPINGS.
    for mapping in corelari:
        mapping_oficial = attack_mapping.get_mapping_by_id(mapping.id_r155)
        assert mapping == mapping_oficial
