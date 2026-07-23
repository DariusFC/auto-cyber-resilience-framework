"""
modules/ml_ids.py

Tab "ML-IDS (Isolation Forest)" — detectie de anomalii in trafic de retea,
folosind un model REAL de Machine Learning (scikit-learn `IsolationForest`),
antrenat efectiv (`.fit`) pe date sintetice generate local, cu predictie
efectiva (`.predict`), nu simulare/hardcodare a rezultatului.

Adaptare a template-ului de curs (ISRA 2026, lab2_temp.py). Fata de
template-ul original (10 randuri, DataFrame scris manual), acest modul:
- genereaza un set sintetic mai mare (implicit 300 randuri), cu un
  generator numpy cu seed fixat (reproductibilitate);
- injecteaza deliberat un mic procent de "anomalii" cu valori extreme
  (durata/octeti mult peste traficul normal), similar spiritului
  template-ului (randurile 120.5/250.0 din exemplul original);
- antreneaza `IsolationForest` pe date standardizate (`StandardScaler`),
  exact ca in template, dar ca functie reutilizabila, nu script global.

IMPORTANT — date sintetice, NU trafic real:
Acest POC NU are acces la capturi reale de trafic de retea (Wireshark,
Zeek/Bro, PCAP) si nu se conecteaza la nicio retea. Coloanele
`duration`, `orig_bytes`, `resp_bytes` sunt generate numeric local,
inspirate ca denumire de campurile tipice unui log Zeek `conn.log`, dar
NU provin dintr-un astfel de log. Rezultatele (`anomaly_status`) sunt
produsul real al modelului `IsolationForest` antrenat pe aceste date
sintetice — nu au valoare operationala/de securitate reala.
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

RANDOM_SEED_IMPLICIT = 42
N_NORMAL_IMPLICIT = 280
N_ANOMALII_IMPLICIT = 20
CONTAMINATION_IMPLICIT = 0.07  # ~ N_ANOMALII_IMPLICIT / (N_NORMAL + N_ANOMALII)


@dataclass
class RezultatMLIDS:
    """Rezultatul unei rulari complete: date + predictii + model antrenat."""
    df: pd.DataFrame
    model: IsolationForest
    scaler: StandardScaler
    n_anomalii_detectate: int
    contamination: float
    seed: int


def genereaza_trafic_sintetic(
    n_normal: int = N_NORMAL_IMPLICIT,
    n_anomalii: int = N_ANOMALII_IMPLICIT,
    seed: int = RANDOM_SEED_IMPLICIT,
) -> pd.DataFrame:
    """
    Genereaza un DataFrame sintetic de "trafic de retea" (3 coloane numerice:
    duration, orig_bytes, resp_bytes), cu un amestec de:
    - trafic normal, esantionat dintr-o distributie apropiata de exemplele
      "normale" din template (durate scurte, volume mici de octeti);
    - un numar mic de anomalii injectate DELIBERAT, cu valori extreme
      (durate lungi, volume mari de octeti), analog randurilor
      120.5/250.0/50000/85000/100000/500000 din template-ul original.

    Reproductibilitate: `np.random.default_rng(seed)` — aceeasi valoare de
    `seed` produce exact acelasi DataFrame la fiecare rulare.
    """
    if n_normal <= 0 or n_anomalii < 0:
        raise ValueError("n_normal trebuie > 0 si n_anomalii >= 0")

    rng = np.random.default_rng(seed)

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
    # amestecare randuri, pastrand reproductibilitatea (acelasi seed => aceeasi ordine)
    df = df.sample(frac=1.0, random_state=int(seed)).reset_index(drop=True)
    return df


def ruleaza_isolation_forest(
    n_normal: int = N_NORMAL_IMPLICIT,
    n_anomalii: int = N_ANOMALII_IMPLICIT,
    seed: int = RANDOM_SEED_IMPLICIT,
    contamination: float = CONTAMINATION_IMPLICIT,
) -> RezultatMLIDS:
    """
    Genereaza traficul sintetic si antreneaza REAL un `IsolationForest`
    (scikit-learn) pe datele standardizate cu `StandardScaler`, exact ca in
    template-ul de curs, dar parametrizat si reutilizabil.

    Pasii (identici ca logica cu template-ul lab2_temp.py):
    1. df = genereaza_trafic_sintetic(...)
    2. X = df[['duration', 'orig_bytes', 'resp_bytes']]
    3. X_scaled = StandardScaler().fit_transform(X)
    4. model = IsolationForest(...).fit(X_scaled)
    5. df['anomaly_status'] = model.predict(X_scaled)   # +1 normal, -1 anomalie

    `anomaly_status` provine STRICT din `model.predict(...)` — nu este
    calculat, presupus sau copiat din coloana `eticheta_injectata` (care e
    pastrata doar pentru comparatie vizuala/didactica, nu ca sursa a
    rezultatului).
    """
    df = genereaza_trafic_sintetic(n_normal=n_normal, n_anomalii=n_anomalii, seed=seed)

    coloane_caracteristici = ["duration", "orig_bytes", "resp_bytes"]
    X = df[coloane_caracteristici]

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=int(seed),
    )
    model.fit(X_scaled)

    df = df.copy()
    df["anomaly_status"] = model.predict(X_scaled)  # rezultat REAL al modelului

    n_anomalii_detectate = int((df["anomaly_status"] == -1).sum())

    return RezultatMLIDS(
        df=df,
        model=model,
        scaler=scaler,
        n_anomalii_detectate=n_anomalii_detectate,
        contamination=contamination,
        seed=int(seed),
    )


def render_ml_ids_tab() -> None:
    """Render Streamlit pentru tab-ul 'ML-IDS (Isolation Forest)'."""
    import streamlit as st
    import plotly.express as px

    st.header("ML-IDS — Detectie anomalii trafic (Isolation Forest)")
    st.caption(
        "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
        "Nu se folosesc si nu se afiseaza date reale de productie Aumovio."
    )
    st.warning(
        "Traficul de retea de mai jos este SINTETIC, generat local cu numpy — NU "
        "provine dintr-o captura reala (Wireshark/Zeek/PCAP nu sunt disponibile in "
        "acest mediu). Modelul `IsolationForest` (scikit-learn) este insa antrenat "
        "REAL pe aceste date: `model.fit(...)` si `model.predict(...)` sunt apeluri "
        "efective, rezultatul `anomaly_status` nu este simulat sau hardcodat."
    )

    col_a, col_b, col_c = st.columns(3)
    with col_a:
        n_normal = st.slider("Numar mostre trafic normal", 50, 1000, N_NORMAL_IMPLICIT, step=10)
    with col_b:
        n_anomalii = st.slider("Numar anomalii injectate", 0, 100, N_ANOMALII_IMPLICIT, step=1)
    with col_c:
        seed = st.number_input("Seed (reproductibilitate)", value=RANDOM_SEED_IMPLICIT, step=1)

    contamination_implicit = min(
        0.5, max(0.01, n_anomalii / max(1, (n_normal + n_anomalii)))
    )

    rezultat = ruleaza_isolation_forest(
        n_normal=int(n_normal),
        n_anomalii=int(n_anomalii),
        seed=int(seed),
        contamination=float(contamination_implicit),
    )

    st.subheader("Rezultate model (calculate din antrenare/predictie reala)")
    col1, col2, col3 = st.columns(3)
    col1.metric("Total mostre", len(rezultat.df))
    col2.metric("Anomalii detectate de model", rezultat.n_anomalii_detectate)
    col3.metric("Contamination folosit", f"{rezultat.contamination:.3f}")

    fig = px.scatter(
        rezultat.df,
        x="orig_bytes",
        y="resp_bytes",
        color=rezultat.df["anomaly_status"].map({1: "normal (model)", -1: "anomalie (model)"}),
        symbol="eticheta_injectata",
        labels={"color": "Predictie IsolationForest"},
        title="orig_bytes vs resp_bytes — colorat dupa predictia reala a modelului",
        hover_data=["duration"],
    )
    st.plotly_chart(fig, width="stretch")

    st.caption(
        "Simbolul punctelor arata eticheta INJECTATA la generarea datelor (doar "
        "pentru comparatie vizuala/didactica); culoarea arata predictia REALA a "
        "modelului (`anomaly_status`, din `model.predict(...)`). Cele doua nu "
        "coincid perfect intotdeauna — este comportamentul asteptat al unui "
        "detector nesupervizat de anomalii, nu o eroare."
    )

    with st.expander("Detaliu tabel (primele 50 randuri)"):
        st.dataframe(rezultat.df.head(50), width="stretch", hide_index=True)
