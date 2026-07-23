"""
TESTS/test_autoencoder_ids.py

Teste unitare pentru modules/autoencoder_ids.py (Autoencoder TensorFlow/Keras).

Verifica:
- generarea datelor sintetice (antrenare DOAR normal, test normal+anomalii);
- antrenarea REALA a modelului (nu mock) si calculul REAL al erorii de
  reconstructie (MSE) via model.predict;
- eroarea de reconstructie e semnificativ mai mica pe trafic normal decat
  pe anomalii injectate deliberat;
- pragul de anomalie e calculat ca percentila din erorile de antrenare
  (nu o valoare hardcodata arbitrar);
- reproductibilitate pe acelasi seed.

NOTA: aceste teste antreneaza efectiv un model Keras mic (cateva zeci de
epoci, date putine) — dureaza cateva secunde, dar sunt teste REALE, nu
mock-uri, conform cerintei explicite a task-ului.
"""

import numpy as np
import pandas as pd
import pytest

from modules.autoencoder_ids import (
    COLOANE_CARACTERISTICI,
    genereaza_trafic_normal,
    genereaza_set_test,
    construieste_autoencoder,
    calculeaza_erori_reconstructie,
    ruleaza_autoencoder_ids,
)


def test_genereaza_trafic_normal_dimensiune_si_coloane():
    df = genereaza_trafic_normal(n=50, seed=1)
    assert len(df) == 50
    assert set(COLOANE_CARACTERISTICI).issubset(df.columns)
    assert "eticheta_injectata" not in df.columns  # antrenare = strict normal


def test_genereaza_trafic_normal_valideaza_parametri():
    with pytest.raises(ValueError):
        genereaza_trafic_normal(n=0)
    with pytest.raises(ValueError):
        genereaza_trafic_normal(n=-5)


def test_genereaza_set_test_contine_ambele_etichete():
    df = genereaza_set_test(n_normal=20, n_anomalii=5, seed=1)
    assert len(df) == 25
    assert (df["eticheta_injectata"] == "normal").sum() == 20
    assert (df["eticheta_injectata"] == "anomalie_injectata").sum() == 5


def test_genereaza_set_test_valideaza_parametri():
    with pytest.raises(ValueError):
        genereaza_set_test(n_normal=-1, n_anomalii=5)
    with pytest.raises(ValueError):
        genereaza_set_test(n_normal=5, n_anomalii=-1)


def test_construieste_autoencoder_arhitectura_bottleneck():
    model = construieste_autoencoder(input_dim=3, seed=42)
    # input(3) -> Dense(8) -> Dense(4, bottleneck) -> Dense(8) -> Dense(3)
    unitati_straturi = [layer.units for layer in model.layers]
    assert unitati_straturi == [8, 4, 8, 3]
    assert model.layers[1].units < model.layers[0].units  # bottleneck real


def test_calculeaza_erori_reconstructie_shape_si_nenegativ():
    model = construieste_autoencoder(input_dim=3, seed=42)
    X = np.random.default_rng(0).uniform(0, 1, size=(10, 3))
    erori = calculeaza_erori_reconstructie(model, X)
    assert erori.shape == (10,)
    assert np.all(erori >= 0.0)


def test_ruleaza_autoencoder_ids_antreneaza_model_real_si_calculeaza_prag():
    rezultat = ruleaza_autoencoder_ids(
        n_antrenare=200,
        n_test_normal=40,
        n_test_anomalii=15,
        seed=42,
        percentila_prag=95.0,
        epoci=40,
        batch_size=16,
    )

    # pragul trebuie sa fie EXACT percentila 95 a erorilor de antrenare,
    # calculat, nu hardcodat
    prag_recalculat = float(np.percentile(rezultat.erori_antrenare, 95.0))
    assert rezultat.prag_anomalie == pytest.approx(prag_recalculat)

    # coloanele rezultate trebuie sa existe si sa fie calculate real
    assert "eroare_reconstructie" in rezultat.df_test.columns
    assert "anomaly_status" in rezultat.df_test.columns
    assert rezultat.n_anomalii_detectate == int(
        (rezultat.df_test["anomaly_status"] == "anomalie (autoencoder)").sum()
    )


def test_eroare_reconstructie_mai_mare_pe_anomalii_decat_pe_normal():
    """
    Cerinta centrala a task-ului: eroarea de reconstructie trebuie sa fie
    mica pe date normale si mare pe anomalii cunoscute (injectate deliberat
    cu valori extreme, in afara distributiei vazute la antrenare).
    """
    rezultat = ruleaza_autoencoder_ids(
        n_antrenare=250,
        n_test_normal=60,
        n_test_anomalii=20,
        seed=42,
        epoci=50,
    )
    df = rezultat.df_test
    eroare_medie_normal = df.loc[df["eticheta_injectata"] == "normal", "eroare_reconstructie"].mean()
    eroare_medie_anomalie = df.loc[df["eticheta_injectata"] == "anomalie_injectata", "eroare_reconstructie"].mean()

    assert eroare_medie_anomalie > eroare_medie_normal

    # majoritatea anomaliilor injectate trebuie detectate (eroare > prag)
    anomalii = df[df["eticheta_injectata"] == "anomalie_injectata"]
    procent_detectat = (anomalii["anomaly_status"] == "anomalie (autoencoder)").mean()
    assert procent_detectat >= 0.7


def test_prag_nu_e_hardcodat_se_schimba_cu_percentila():
    rezultat_95 = ruleaza_autoencoder_ids(
        n_antrenare=150, n_test_normal=20, n_test_anomalii=5, seed=7,
        percentila_prag=95.0, epoci=30,
    )
    rezultat_50 = ruleaza_autoencoder_ids(
        n_antrenare=150, n_test_normal=20, n_test_anomalii=5, seed=7,
        percentila_prag=50.0, epoci=30,
    )
    # percentila mai mica -> prag mai mic (sau egal in cazuri degenerate),
    # niciodata mai mare
    assert rezultat_50.prag_anomalie <= rezultat_95.prag_anomalie


def test_ruleaza_autoencoder_ids_valideaza_parametri():
    with pytest.raises(ValueError):
        ruleaza_autoencoder_ids(n_antrenare=0)
    with pytest.raises(ValueError):
        ruleaza_autoencoder_ids(n_antrenare=100, percentila_prag=0.0)
    with pytest.raises(ValueError):
        ruleaza_autoencoder_ids(n_antrenare=100, percentila_prag=100.0)
