"""
modules/autoencoder_ids.py

Tab "Autoencoder (Anomalii Complexe)" — detectie de anomalii de retea
folosind un Autoencoder REAL (TensorFlow/Keras, `Dense` cu bottleneck),
antrenat efectiv (`.fit`) DOAR pe trafic normal sintetic, cu eroare de
reconstructie (MSE) calculata REAL prin `.predict(...)`, nu simulata sau
hardcodata.

Continuare directa a `modules/ml_ids.py` (JOB 10, IsolationForest), pentru
acelasi tip de date sintetice de "trafic de retea" (duration, orig_bytes,
resp_bytes), dar cu o abordare diferita, mai capabila pe anomalii complexe
(neliniare): un autoencoder invata sa reconstruiasca traficul NORMAL; cand
i se prezinta o mostra anormala, eroarea de reconstructie (MSE intre input
si output) tinde sa fie mult mai mare, pentru ca reteaua nu a vazut
niciodata astfel de tipare in antrenare.

IMPORTANT — date sintetice, NU trafic real:
La fel ca in `ml_ids.py`, coloanele `duration`, `orig_bytes`, `resp_bytes`
sunt generate numeric local (numpy), inspirate ca denumire de campurile
tipice unui log Zeek `conn.log`, dar NU provin dintr-o captura reala de
retea (Wireshark/Zeek/PCAP nu sunt disponibile in acest mediu).

IMPORTANT — model REAL antrenat, nu simulare:
Arhitectura Keras (`input(3) -> Dense(8) -> Dense(4, bottleneck) -> Dense(8)
-> Dense(3, output)`) este antrenata efectiv cu `model.fit(...)` DOAR pe
esantioane de trafic normal (`MinMaxScaler`-izate in [0,1], cerinta a
activarilor sigmoid/relu folosite). Eroarea de reconstructie (MSE) raportata
provine STRICT din `model.predict(...)` aplicat pe setul de test (trafic
normal + anomalii injectate deliberat), nu este presupusa sau copiata dintr-o
eticheta. Pragul de anomalie este calculat ca percentila (implicit 95) a
erorilor de reconstructie observate pe SETUL DE ANTRENARE (trafic normal),
NU o valoare hardcodata arbitrar.
"""

from dataclasses import dataclass, field
from importlib.util import find_spec

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler

RANDOM_SEED_IMPLICIT = 42
N_ANTRENARE_IMPLICIT = 400          # mostre normale folosite DOAR pentru antrenare
N_TEST_NORMAL_IMPLICIT = 100        # mostre normale in setul de test (validare)
N_TEST_ANOMALII_IMPLICIT = 20       # anomalii injectate deliberat in setul de test
PERCENTILA_PRAG_IMPLICIT = 95.0     # percentila erorilor pe antrenare -> prag anomalie
EPOCI_IMPLICIT = 60
BATCH_SIZE_IMPLICIT = 16

COLOANE_CARACTERISTICI = ["duration", "orig_bytes", "resp_bytes"]


def tensorflow_disponibil() -> bool:
    """Indica dacă runtime-ul poate încărca backend-ul TensorFlow."""
    return find_spec("tensorflow") is not None


@dataclass
class RezultatAutoencoderIDS:
    """Rezultatul unei rulari complete: date de test + erori + model antrenat."""
    df_test: pd.DataFrame
    erori_antrenare: np.ndarray
    prag_anomalie: float
    percentila_prag: float
    model: object = field(repr=False)
    scaler: MinMaxScaler
    seed: int
    n_anomalii_detectate: int = 0


def genereaza_trafic_normal(
    n: int,
    seed: int = RANDOM_SEED_IMPLICIT,
) -> pd.DataFrame:
    """
    Genereaza DOAR trafic normal sintetic (3 coloane numerice: duration,
    orig_bytes, resp_bytes), aceeasi distributie "normala" ca in
    `modules.ml_ids.genereaza_trafic_sintetic`, dar FARA nicio anomalie
    injectata (autoencoder-ul trebuie antrenat exclusiv pe normal).

    Reproductibilitate: `np.random.default_rng(seed)`.
    """
    if n <= 0:
        raise ValueError("n trebuie sa fie > 0")

    rng = np.random.default_rng(seed)
    duration = rng.uniform(0.05, 2.0, size=n)
    orig_bytes = rng.normal(loc=150, scale=40, size=n).clip(min=10)
    resp_bytes = rng.normal(loc=300, scale=90, size=n).clip(min=10)

    return pd.DataFrame(
        {
            "duration": duration,
            "orig_bytes": orig_bytes,
            "resp_bytes": resp_bytes,
        }
    )


def genereaza_set_test(
    n_normal: int = N_TEST_NORMAL_IMPLICIT,
    n_anomalii: int = N_TEST_ANOMALII_IMPLICIT,
    seed: int = RANDOM_SEED_IMPLICIT,
) -> pd.DataFrame:
    """
    Genereaza setul de TEST: trafic normal + anomalii injectate deliberat cu
    valori extreme (durate lungi, volume mari de octeti), analog
    `modules.ml_ids.genereaza_trafic_sintetic` (JOB 10), pentru a putea
    compara eroarea de reconstructie normal vs. anomalie.

    Seed-ul folosit este derivat (seed + 1) fata de setul de ANTRENARE, ca
    cele doua seturi (antrenare vs. test) sa nu fie identice ca esantioane,
    pastrand totusi reproductibilitatea stricta pentru acelasi `seed` de intrare.
    """
    if n_normal < 0 or n_anomalii < 0:
        raise ValueError("n_normal si n_anomalii trebuie >= 0")

    rng = np.random.default_rng(int(seed) + 1)

    duration_normal = rng.uniform(0.05, 2.0, size=n_normal)
    orig_bytes_normal = rng.normal(loc=150, scale=40, size=n_normal).clip(min=10)
    resp_bytes_normal = rng.normal(loc=300, scale=90, size=n_normal).clip(min=10)

    duration_anomalii = rng.uniform(80.0, 300.0, size=n_anomalii)
    orig_bytes_anomalii = rng.uniform(30_000, 100_000, size=n_anomalii)
    resp_bytes_anomalii = rng.uniform(60_000, 550_000, size=n_anomalii)

    df = pd.DataFrame(
        {
            "duration": np.concatenate([duration_normal, duration_anomalii]),
            "orig_bytes": np.concatenate([orig_bytes_normal, orig_bytes_anomalii]),
            "resp_bytes": np.concatenate([resp_bytes_normal, resp_bytes_anomalii]),
            "eticheta_injectata": ["normal"] * n_normal + ["anomalie_injectata"] * n_anomalii,
        }
    )
    df = df.sample(frac=1.0, random_state=int(seed)).reset_index(drop=True)
    return df


def construieste_autoencoder(input_dim: int = 3, seed: int = RANDOM_SEED_IMPLICIT):
    """
    Construieste arhitectura Keras a autoencoder-ului:
    input(input_dim) -> Dense(8, relu) -> Dense(4, relu, bottleneck)
    -> Dense(8, relu) -> Dense(input_dim, sigmoid).

    Activarea `sigmoid` pe stratul de iesire cere date scalate in [0,1]
    (motivul pentru care se foloseste `MinMaxScaler`, nu `StandardScaler`
    ca in `ml_ids.py`). Optimizator `adam`, loss `mse` (chiar metrica
    folosita ulterior ca eroare de reconstructie).
    """
    import tensorflow as tf

    tf.keras.utils.set_random_seed(int(seed))

    model = tf.keras.Sequential(
        [
            tf.keras.layers.Input(shape=(input_dim,)),
            tf.keras.layers.Dense(8, activation="relu", name="encoder_1"),
            tf.keras.layers.Dense(4, activation="relu", name="bottleneck"),
            tf.keras.layers.Dense(8, activation="relu", name="decoder_1"),
            tf.keras.layers.Dense(input_dim, activation="sigmoid", name="output"),
        ],
        name="autoencoder_ids",
    )
    model.compile(optimizer="adam", loss="mse")
    return model


def calculeaza_erori_reconstructie(model, X_scaled: np.ndarray) -> np.ndarray:
    """
    Ruleaza REAL `model.predict(X_scaled)` si calculeaza eroarea de
    reconstructie per mostra ca MSE (media patratelor diferentelor pe cele
    3 caracteristici) intre input si reconstructia produsa de autoencoder.
    Nu este o valoare presupusa/simulata — provine direct din model.
    """
    reconstructie = model.predict(X_scaled, verbose=0)
    erori = np.mean(np.square(X_scaled - reconstructie), axis=1)
    return erori


def ruleaza_autoencoder_ids(
    n_antrenare: int = N_ANTRENARE_IMPLICIT,
    n_test_normal: int = N_TEST_NORMAL_IMPLICIT,
    n_test_anomalii: int = N_TEST_ANOMALII_IMPLICIT,
    seed: int = RANDOM_SEED_IMPLICIT,
    percentila_prag: float = PERCENTILA_PRAG_IMPLICIT,
    epoci: int = EPOCI_IMPLICIT,
    batch_size: int = BATCH_SIZE_IMPLICIT,
) -> RezultatAutoencoderIDS:
    """
    Pipeline complet:
    1. Genereaza trafic normal DOAR pentru antrenare (`genereaza_trafic_normal`).
    2. Scaleaza cu `MinMaxScaler` (fit STRICT pe antrenare, apoi `.transform`
       si pe test — nu se face `fit` pe test, ca sa nu se scurga informatie).
    3. Construieste si antreneaza autoencoder-ul (`model.fit`) DOAR pe
       traficul normal de antrenare.
    4. Calculeaza eroarea de reconstructie pe ANTRENARE -> pragul de anomalie
       este percentila (implicit 95) a acestor erori (NU hardcodat).
    5. Genereaza setul de TEST (normal + anomalii injectate), calculeaza
       eroarea de reconstructie REALA pe test, clasifica drept anomalie
       orice mostra cu eroare > prag.
    """
    if n_antrenare <= 0:
        raise ValueError("n_antrenare trebuie sa fie > 0")
    if not (0.0 < percentila_prag < 100.0):
        raise ValueError("percentila_prag trebuie sa fie in intervalul (0, 100)")

    df_antrenare = genereaza_trafic_normal(n=n_antrenare, seed=seed)
    X_antrenare = df_antrenare[COLOANE_CARACTERISTICI].to_numpy()

    scaler = MinMaxScaler()
    X_antrenare_scaled = scaler.fit_transform(X_antrenare)

    model = construieste_autoencoder(input_dim=len(COLOANE_CARACTERISTICI), seed=seed)
    model.fit(
        X_antrenare_scaled,
        X_antrenare_scaled,
        epochs=int(epoci),
        batch_size=int(batch_size),
        shuffle=True,
        verbose=0,
    )

    erori_antrenare = calculeaza_erori_reconstructie(model, X_antrenare_scaled)
    prag_anomalie = float(np.percentile(erori_antrenare, percentila_prag))

    df_test = genereaza_set_test(
        n_normal=n_test_normal, n_anomalii=n_test_anomalii, seed=seed
    )
    X_test = df_test[COLOANE_CARACTERISTICI].to_numpy()
    X_test_scaled = scaler.transform(X_test)  # NUMAI transform, fit e strict pe antrenare

    erori_test = calculeaza_erori_reconstructie(model, X_test_scaled)

    df_test = df_test.copy()
    df_test["eroare_reconstructie"] = erori_test
    df_test["anomaly_status"] = np.where(
        erori_test > prag_anomalie, "anomalie (autoencoder)", "normal (autoencoder)"
    )

    n_anomalii_detectate = int((df_test["anomaly_status"] == "anomalie (autoencoder)").sum())

    return RezultatAutoencoderIDS(
        df_test=df_test,
        erori_antrenare=erori_antrenare,
        prag_anomalie=prag_anomalie,
        percentila_prag=float(percentila_prag),
        model=model,
        scaler=scaler,
        seed=int(seed),
        n_anomalii_detectate=n_anomalii_detectate,
    )


def render_autoencoder_tab() -> None:
    """Render Streamlit pentru tab-ul 'Autoencoder (Anomalii Complexe)'."""
    import streamlit as st
    import plotly.express as px

    st.header("Autoencoder — Detectie anomalii complexe (TensorFlow/Keras)")
    st.caption(
        "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
        "Nu se folosesc si nu se afiseaza date reale de productie Aumovio."
    )

    if not tensorflow_disponibil():
        st.warning(
            "Modulul Autoencoder nu este disponibil în acest runtime: TensorFlow "
            "CPU 2.21 nu oferă pachet pentru Python 3.14. Restul aplicației rămâne "
            "funcțional. Pentru demonstrația completă, redeploy cu Python 3.12."
        )
        return

    st.warning(
        "Traficul de retea de mai jos este SINTETIC, generat local cu numpy — NU "
        "provine dintr-o captura reala (Wireshark/Zeek/PCAP nu sunt disponibile in "
        "acest mediu). Autoencoder-ul (`tensorflow.keras`) este insa antrenat REAL, "
        "DOAR pe trafic normal (`model.fit(...)`): eroarea de reconstructie (MSE) "
        "si pragul de anomalie (percentila erorilor pe antrenare) sunt calculate "
        "efectiv, nu simulate/hardcodate."
    )

    col_a, col_b, col_c = st.columns(3)
    with col_a:
        n_antrenare = st.slider(
            "Mostre trafic normal (antrenare)", 100, 1000, N_ANTRENARE_IMPLICIT, step=50,
            key="autoencoder_ids_n_antrenare",
        )
    with col_b:
        n_test_anomalii = st.slider(
            "Anomalii injectate (test)", 0, 100, N_TEST_ANOMALII_IMPLICIT, step=1,
            key="autoencoder_ids_n_test_anomalii",
        )
    with col_c:
        percentila_prag = st.slider(
            "Percentila prag anomalie (din erori antrenare)", 80.0, 99.9,
            PERCENTILA_PRAG_IMPLICIT, step=0.5,
            key="autoencoder_ids_percentila_prag",
        )

    seed = st.number_input(
        "Seed (reproductibilitate)",
        value=RANDOM_SEED_IMPLICIT,
        step=1,
        key="autoencoder_ids_seed",
    )

    with st.spinner("Se antreneaza autoencoder-ul (TensorFlow/Keras)..."):
        rezultat = ruleaza_autoencoder_ids(
            n_antrenare=int(n_antrenare),
            n_test_anomalii=int(n_test_anomalii),
            seed=int(seed),
            percentila_prag=float(percentila_prag),
        )

    st.subheader("Rezultate model (calculate din antrenare/predictie reala)")
    col1, col2, col3 = st.columns(3)
    col1.metric("Total mostre test", len(rezultat.df_test))
    col2.metric("Anomalii detectate de autoencoder", rezultat.n_anomalii_detectate)
    col3.metric(
        f"Prag anomalie (percentila {rezultat.percentila_prag:.0f} din antrenare)",
        f"{rezultat.prag_anomalie:.5f}",
    )

    df_erori_antrenare = pd.DataFrame(
        {
            "eroare_reconstructie": rezultat.erori_antrenare,
            "sursa": "normal (antrenare)",
        }
    )
    df_erori_test = pd.DataFrame(
        {
            "eroare_reconstructie": rezultat.df_test["eroare_reconstructie"],
            "sursa": rezultat.df_test["eticheta_injectata"],
        }
    )
    df_histograma = pd.concat([df_erori_antrenare, df_erori_test], ignore_index=True)

    fig = px.histogram(
        df_histograma,
        x="eroare_reconstructie",
        color="sursa",
        barmode="overlay",
        nbins=60,
        title="Eroare de reconstructie (MSE) — normal vs. anomalii injectate",
        labels={"eroare_reconstructie": "Eroare de reconstructie (MSE)"},
    )
    fig.add_vline(
        x=rezultat.prag_anomalie,
        line_dash="dash",
        line_color="red",
        annotation_text=f"Prag (percentila {rezultat.percentila_prag:.0f})",
    )
    st.plotly_chart(fig, width="stretch")

    st.caption(
        "Linia rosie punctata marcheaza pragul de anomalie: percentila "
        f"{rezultat.percentila_prag:.0f} a erorilor de reconstructie observate PE "
        "SETUL DE ANTRENARE (trafic normal) — NU o valoare aleasa arbitrar. "
        "Mostrele din setul de test cu eroare peste acest prag sunt clasificate "
        "drept 'anomalie (autoencoder)'."
    )

    with st.expander("Detaliu tabel test (primele 50 randuri)"):
        st.dataframe(
            rezultat.df_test.head(50), width="stretch", hide_index=True
        )
