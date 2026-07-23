"""
modules/xgboost_scada.py

Tab "XGBoost SCADA (ICS)" — clasificare binara REALA (atac/normal) pe un
dataset sintetic de telemetrie OT/SCADA (temperature, pressure, plc_status,
is_attack), folosind `xgboost.XGBClassifier` antrenat efectiv.

Adaptare a template-ului de curs (ISRA 2026, Lab 7 — XGBoost pe date ICS).
Ca si in `modules/malware_ml.py` (JOB10), metricile (F1, feature importance)
sunt calculate DIN modelul antrenat, niciodata hardcodate.

IMPORTANT — date sintetice, NU telemetrie reala Aumovio/SCADA:
Dataset-ul este generat integral local cu numpy (nu provine dintr-un
istoric real de senzori OT) — rezultatele (F1, feature importance) sunt
reale PENTRU ACEST DATASET SINTETIC, nu constituie o evaluare a unui
sistem SCADA real.

Dezechilibru de clasa: `is_attack` este generat cu p=[0.7, 0.3] (~70%
normal / ~30% atac), similar stilului `malware_ml.py`. `scale_pos_weight`
folosit de XGBoost NU este hardcodat, ci CALCULAT din datele de antrenare
efective: raportul (nr. negative / nr. pozitive) pe setul de antrenament
(recomandarea oficiala XGBoost pentru clase dezechilibrate).

Corelare cu MITRE ATT&CK for ICS: se reutilizeaza DIRECT (import, nu
retipare de ID-uri noi) maparile deja verificate din `modules/attack_mapping.py`
pentru R155-C1 (T0828 — Loss of Productivity and Revenue) si R155-C6
(T0831 — Manipulation of Control), singurele doua intrari cu componenta
ICS relevanta in tabelul existent. O predictie de atac pe telemetria OT
este corelata ilustrativ cu aceste doua tehnici (nu se inventeaza ID-uri
ATT&CK-ICS noi).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from modules import attack_mapping

RANDOM_SEED_IMPLICIT = 42
N_SAMPLES_IMPLICIT = 1000
TEST_SIZE_IMPLICIT = 0.2

FEATURE_COLS = ["temperature", "pressure", "plc_status"]
TARGET_COL = "is_attack"

# ID-urile R155 (deja verificate in modules/attack_mapping.py) care au o
# tehnica MITRE ATT&CK for ICS asociata — singurele relevante pentru un
# scenariu SCADA/OT. Nu se introduc ID-uri noi aici.
ID_R155_CU_COMPONENTA_ICS = ["R155-C1", "R155-C6"]


@dataclass
class RezultatXGBoostSCADA:
    """Rezultatul antrenarii reale a XGBoost pe telemetria OT sintetica."""
    df: pd.DataFrame
    model: XGBClassifier
    f1: float
    scale_pos_weight: float
    feature_importances: pd.Series
    n_pozitive_train: int
    n_negative_train: int
    seed: int


def genereaza_dataset_scada(
    n_samples: int = N_SAMPLES_IMPLICIT,
    seed: int = RANDOM_SEED_IMPLICIT,
) -> pd.DataFrame:
    """
    Genereaza dataset-ul sintetic de telemetrie OT/SCADA:
    - `temperature` (grade C, plaja normala de proces industrial ilustrativa)
    - `pressure` (bar, plaja normala de proces industrial ilustrativa)
    - `plc_status` (0 = OK, 1 = stare anormala raportata de automat)
    - `is_attack` (eticheta, ~70% normal / ~30% atac, ca in `malware_ml.py`)

    Reproductibilitate: `np.random.default_rng(seed)` — acelasi seed produce
    exact acelasi dataset.
    """
    if n_samples <= 0:
        raise ValueError("n_samples trebuie sa fie > 0")

    rng = np.random.default_rng(seed)
    is_attack = rng.choice([0, 1], size=n_samples, p=[0.7, 0.3])

    # Telemetrie normala: temperatura/presiune in jurul unui punct de
    # functionare stabil, plc_status majoritar OK (0). Variatie (scale)
    # deliberat mai mare decat un caz "de manual", ca sa existe suprapunere
    # reala cu clasa de atac (nu o separare artificiala, banala).
    temperature_normal = rng.normal(loc=70.0, scale=9.0, size=n_samples)
    pressure_normal = rng.normal(loc=30.0, scale=6.0, size=n_samples)
    plc_status_normal = rng.choice([0, 1], size=n_samples, p=[0.88, 0.12])

    # Telemetrie sub atac: deviatii moderate (manipulare de senzori/control,
    # in linie cu T0831 - Manipulation of Control), plc_status anormal mai
    # frecvent, dar cu suprapunere reala fata de distributia normala de mai
    # sus (clasificare nu e trivial de perfecta pe acest dataset sintetic).
    temperature_attack = rng.normal(loc=86.0, scale=10.0, size=n_samples)
    pressure_attack = rng.normal(loc=42.0, scale=8.0, size=n_samples)
    plc_status_attack = rng.choice([0, 1], size=n_samples, p=[0.4, 0.6])

    mask_attack = is_attack == 1
    temperature = np.where(mask_attack, temperature_attack, temperature_normal)
    pressure = np.where(mask_attack, pressure_attack, pressure_normal)
    plc_status = np.where(mask_attack, plc_status_attack, plc_status_normal)

    df = pd.DataFrame(
        {
            "temperature": temperature,
            "pressure": pressure,
            "plc_status": plc_status.astype(int),
            "is_attack": is_attack.astype(int),
        }
    )
    return df


def antreneaza_xgboost_scada(
    n_samples: int = N_SAMPLES_IMPLICIT,
    seed: int = RANDOM_SEED_IMPLICIT,
    test_size: float = TEST_SIZE_IMPLICIT,
) -> RezultatXGBoostSCADA:
    """
    Antreneaza REAL `xgboost.XGBClassifier` pe dataset-ul sintetic de
    telemetrie OT/SCADA.

    `scale_pos_weight` este CALCULAT din setul de antrenament efectiv
    (nr. negative / nr. pozitive), nu hardcodat — conform recomandarii
    oficiale XGBoost pentru clase dezechilibrate.

    `f1` (F1-score pe setul de test) si `feature_importances` (din
    `model.feature_importances_`) sunt calculate STRICT din modelul
    antrenat, nu constante fixe.
    """
    df = genereaza_dataset_scada(n_samples=n_samples, seed=seed)

    X = df[FEATURE_COLS]
    y = df[TARGET_COL]

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=int(seed), stratify=y
    )

    n_pozitive_train = int((y_train == 1).sum())
    n_negative_train = int((y_train == 0).sum())
    if n_pozitive_train == 0:
        raise ValueError(
            "Setul de antrenament nu contine nicio mostra pozitiva (is_attack=1) "
            "— scale_pos_weight nu poate fi calculat. Creste n_samples."
        )
    scale_pos_weight = n_negative_train / n_pozitive_train

    model = XGBClassifier(
        n_estimators=100,
        random_state=int(seed),
        scale_pos_weight=scale_pos_weight,
        eval_metric="logloss",
    )
    model.fit(X_train, y_train)

    predictii = model.predict(X_test)
    f1 = float(f1_score(y_test, predictii))

    feature_importances = pd.Series(
        model.feature_importances_, index=FEATURE_COLS
    ).sort_values(ascending=False)

    return RezultatXGBoostSCADA(
        df=df,
        model=model,
        f1=f1,
        scale_pos_weight=float(scale_pos_weight),
        feature_importances=feature_importances,
        n_pozitive_train=n_pozitive_train,
        n_negative_train=n_negative_train,
        seed=int(seed),
    )


def coreleaza_cu_attack_ics() -> List[attack_mapping.AttackMapping]:
    """
    Returneaza intrarile din `modules/attack_mapping.py` (deja verificate,
    NU retipărite aici) care au o tehnica MITRE ATT&CK for ICS asociata —
    T0828 (R155-C1) si T0831 (R155-C6) — folosite ca si corelare ilustrativa
    pentru o predictie de atac pe telemetria OT/SCADA de mai sus.
    """
    return [
        attack_mapping.get_mapping_by_id(id_r155)
        for id_r155 in ID_R155_CU_COMPONENTA_ICS
    ]


def predicteaza_mostra(
    model: XGBClassifier, temperature: float, pressure: float, plc_status: int
) -> int:
    """Predictie XGBoost reala (nu simulata) pentru o singura mostra OT introdusa manual."""
    X_mostra = pd.DataFrame(
        [{"temperature": temperature, "pressure": pressure, "plc_status": plc_status}]
    )[FEATURE_COLS]
    return int(model.predict(X_mostra)[0])


def render_xgboost_scada_tab() -> None:
    """Render Streamlit pentru tab-ul 'XGBoost SCADA (ICS)'."""
    import plotly.express as px
    import streamlit as st

    st.header("XGBoost SCADA (ICS) — clasificare atac/normal pe telemetrie OT")
    st.caption(
        "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
        "Nu se folosesc si nu se afiseaza date reale de productie Aumovio."
    )
    st.warning(
        "Dataset-ul de telemetrie (temperature, pressure, plc_status, is_attack) "
        "este SINTETIC, generat local cu numpy — NU provine dintr-un istoric real "
        "de senzori SCADA/OT. Modelul XGBoost este insa antrenat REAL (.fit/.predict "
        "efective); F1-score si feature importance de mai jos sunt calculate din "
        "predictiile reale ale modelului pe setul de test, nu sunt cifre fixe."
    )

    col_a, col_b = st.columns(2)
    with col_a:
        n_samples = st.slider(
            "Numar mostre dataset", 200, 5000, N_SAMPLES_IMPLICIT, step=100, key="xgb_scada_n"
        )
    with col_b:
        seed = st.number_input(
            "Seed (reproductibilitate)", value=RANDOM_SEED_IMPLICIT, step=1, key="xgb_scada_seed"
        )

    rezultat = antreneaza_xgboost_scada(n_samples=int(n_samples), seed=int(seed))

    st.subheader("Metrici model (calculate din antrenare/predictie reala)")
    col1, col2, col3 = st.columns(3)
    col1.metric("F1-score (set de test)", f"{rezultat.f1:.3f}")
    col2.metric("scale_pos_weight (calculat)", f"{rezultat.scale_pos_weight:.2f}")
    col3.metric(
        "Mostre pozitive/negative (train)",
        f"{rezultat.n_pozitive_train} / {rezultat.n_negative_train}",
    )

    st.markdown("---")
    st.subheader("Feature Importance (real, din model.feature_importances_)")
    fig = px.bar(
        rezultat.feature_importances,
        orientation="h",
        labels={"index": "Feature", "value": "Importanta (XGBoost)"},
        title="Feature Importance — XGBoost SCADA",
    )
    fig.update_layout(showlegend=False)
    st.plotly_chart(fig, width="stretch")

    st.markdown("---")
    st.subheader("Corelare cu MITRE ATT&CK for ICS (din modules/attack_mapping.py)")
    st.caption(
        "Reutilizare directa a maparilor deja verificate — nu se introduc ID-uri "
        "ATT&CK-ICS noi in acest tab."
    )
    for mapping in coreleaza_cu_attack_ics():
        st.markdown(
            f"- **{mapping.id_r155}** -> `{mapping.attack_ics}` — {mapping.nota}"
        )

    st.markdown("---")
    st.subheader("Predictie manuala pe o mostra OT introdusa de utilizator")
    col_p1, col_p2, col_p3 = st.columns(3)
    with col_p1:
        temperature_in = st.number_input("Temperature (°C)", value=95.0, key="xgb_scada_temp")
    with col_p2:
        pressure_in = st.number_input("Pressure (bar)", value=55.0, key="xgb_scada_press")
    with col_p3:
        plc_status_in = st.selectbox("PLC status", options=[0, 1], index=1, key="xgb_scada_plc")

    if st.button("Prezice (XGBoost real)", type="primary", key="xgb_scada_predict_button"):
        predictie = predicteaza_mostra(
            rezultat.model,
            temperature=float(temperature_in),
            pressure=float(pressure_in),
            plc_status=int(plc_status_in),
        )
        if predictie == 1:
            st.error(
                "Predictie: ATAC detectat (is_attack=1) — corelat ilustrativ cu "
                "T0828/T0831 (ATT&CK for ICS), vezi maparea de mai sus."
            )
        else:
            st.success("Predictie: telemetrie NORMALA (is_attack=0).")

        st.session_state["xgb_scada_ultima_predictie"] = {
            "temperature": float(temperature_in),
            "pressure": float(pressure_in),
            "plc_status": int(plc_status_in),
            "predictie_is_attack": predictie,
            "f1_model": rezultat.f1,
        }
