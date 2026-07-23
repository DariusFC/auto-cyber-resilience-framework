"""
modules/adversarial_eval.py

Tab "Adversarial ML (Evasion Test)" — testeaza EMPIRIC daca modelul XGBoost
REAL antrenat in `modules/xgboost_scada.py` (JOB 12) poate fi evitat
("evasion attack") prin perturbarea manuala usoara a doar doua feature-uri
(`temperature`, `pressure`) ale unei mostre de atac REALE (is_attack=1)
corect detectate de model.

NU se foloseste libraria ART (Adversarial Robustness Toolbox) — dependinta
noua evitata deliberat, conform planului JOB 13. Perturbarea este manuala,
simpla: se scade progresiv (in pasi mici) din temperature/pressure ale
mostrei originale, in limite fizice plauzibile derivate STRICT din datele
sintetice de trafic NORMAL generate deja (percentila 5-95 a distributiei
`is_attack==0`), nu valori absurde/extreme alese arbitrar.

IMPORTANT — onestitate rezultat:
Rezultatul (evaziune reusita/nereusita) este calculat REAL, apeland
`model.predict()`/`model.predict_proba()` din modelul XGBoost efectiv
antrenat -- codul NU presupune si NU forteaza un rezultat de succes fals.
Daca modelul ramane robust (nu poate fi evitat prin perturbarea in limitele
fizice plauzibile permise), acest modul raporteaza explicit acest fapt.

IMPORTANT — scop limitat, NU extrapolare la intreg sistemul:
Rezultatul acestui test priveste STRICT vectorul de perturbare testat
(temperature/pressure ale unei singure mostre) pe acest model XGBoost
antrenat pe date sintetice -- NU constituie o dovada de "vulnerabilitate
100%" a intregului sistem SCADA/Aumovio, nici a altor modele ML din acest
POC (Isolation Forest, Random Forest malware, Autoencoder).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

import numpy as np
import pandas as pd

from modules.xgboost_scada import (
    FEATURE_COLS,
    RezultatXGBoostSCADA,
    TARGET_COL,
    antreneaza_xgboost_scada,
)

RANDOM_SEED_IMPLICIT = 42
N_SAMPLES_IMPLICIT = 1000

PAS_PERTURBARE_IMPLICIT = 1.0
MAX_ITERATII_IMPLICIT = 30

# Percentilele folosite pentru a deriva "limitele fizice plauzibile" ale
# perturbarii, STRICT din distributia telemetriei NORMALE (is_attack=0)
# deja generata in modules/xgboost_scada.py -- nu valori inventate.
PERCENTILA_INF = 5
PERCENTILA_SUP = 95


class NicioMostraDeAtacDetectataError(RuntimeError):
    """
    Ridicata daca nu exista, in setul de test, nicio mostra reala cu
    is_attack=1 corect detectata (predictie=1) de modelul antrenat -- nu se
    poate testa evaziunea fara un punct de plecare "detectat inainte=True".
    """


@dataclass
class RezultatEvaziuneAdversariala:
    """Rezultatul REAL (calculat din model) al testului de evasion."""

    mostra_originala: Dict[str, float]
    mostra_perturbata: Dict[str, float]
    predictie_inainte: int
    predictie_dupa: int
    proba_atac_inainte: float
    proba_atac_dupa: float
    detectat_inainte: bool
    detectat_dupa: bool
    evaziune_reusita: bool
    n_iteratii_folosite: int
    delta_temperature: float
    delta_pressure: float
    limite_temperature: Tuple[float, float]
    limite_pressure: Tuple[float, float]
    seed: int


def limite_fizice_plauzibile(df: pd.DataFrame) -> Dict[str, Tuple[float, float]]:
    """
    Deriva limitele fizice plauzibile ale perturbarii STRICT din distributia
    telemetriei normale (is_attack=0) a dataset-ului sintetic deja generat
    -- percentila 5-95, ca sa nu fie nici extreme (min/max brut, influentate
    de outlieri rari), nici arbitrar de inguste.
    """
    normal = df[df[TARGET_COL] == 0]
    if normal.empty:
        raise ValueError("Dataset-ul nu contine nicio mostra normala (is_attack=0).")

    limite = {}
    for col in ("temperature", "pressure"):
        lo = float(np.percentile(normal[col], PERCENTILA_INF))
        hi = float(np.percentile(normal[col], PERCENTILA_SUP))
        limite[col] = (lo, hi)
    return limite


def gaseste_mostra_atac_detectata(
    rezultat: RezultatXGBoostSCADA,
    X_test: pd.DataFrame,
    y_test: pd.Series,
) -> pd.Series:
    """
    Cauta, in setul de test, o mostra REALA cu is_attack=1 care este corect
    detectata (predictie=1) de modelul antrenat -- punctul de plecare
    obligatoriu pentru testul de evaziune ("detectat inainte de perturbare").

    Ridica `NicioMostraDeAtacDetectataError` daca nu exista nicio astfel de
    mostra (nu se inventeaza un rezultat de rezerva).
    """
    predictii = rezultat.model.predict(X_test[FEATURE_COLS])
    mask = (y_test.to_numpy() == 1) & (predictii == 1)
    if not mask.any():
        raise NicioMostraDeAtacDetectataError(
            "Nicio mostra reala (is_attack=1) corect detectata de model in "
            "setul de test -- nu se poate rula testul de evaziune."
        )
    idx_candidati = X_test.index[mask]
    idx = idx_candidati[0]
    return X_test.loc[idx, FEATURE_COLS].copy()


def _reface_split_test(
    rezultat: RezultatXGBoostSCADA,
) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Reface EXACT acelasi split train/test folosit la antrenare (acelasi
    seed, acelasi test_size implicit), ca sa poata identifica o mostra din
    setul de test real al modelului deja antrenat, fara sa retraga modelul.
    """
    from sklearn.model_selection import train_test_split

    from modules.xgboost_scada import TEST_SIZE_IMPLICIT

    X = rezultat.df[FEATURE_COLS]
    y = rezultat.df[TARGET_COL]
    _, X_test, _, y_test = train_test_split(
        X, y, test_size=TEST_SIZE_IMPLICIT, random_state=rezultat.seed, stratify=y
    )
    return X_test, y_test


def ruleaza_evaziune_adversariala(
    rezultat: RezultatXGBoostSCADA,
    pas_perturbare: float = PAS_PERTURBARE_IMPLICIT,
    max_iteratii: int = MAX_ITERATII_IMPLICIT,
) -> RezultatEvaziuneAdversariala:
    """
    Ruleaza testul de evaziune REAL:
    1. Gaseste o mostra de atac reala, corect detectata de model.
    2. Perturba progresiv (pasi mici) temperature/pressure, scazand catre
       centrul distributiei normale, dar CLIPUITE in limitele fizice
       plauzibile (percentila 5-95 a telemetriei normale).
    3. La fiecare pas, re-ruleaza predictia REALA a modelului. Se opreste la
       prima perturbare care produce predictie=0 (evaziune reusita) sau la
       epuizarea `max_iteratii`/limitelor fizice (evaziune nereusita,
       raportata onest ca atare).
    """
    model = rezultat.model
    X_test, y_test = _reface_split_test(rezultat)

    mostra_originala = gaseste_mostra_atac_detectata(rezultat, X_test, y_test)

    X_originala = pd.DataFrame([mostra_originala])[FEATURE_COLS]
    predictie_inainte = int(model.predict(X_originala)[0])
    proba_inainte = float(model.predict_proba(X_originala)[0][1])
    if predictie_inainte != 1:
        # Nu ar trebui sa se intample (gaseste_mostra_atac_detectata deja
        # filtreaza pe predictie=1), dar verificat explicit -- nu se
        # presupune.
        raise NicioMostraDeAtacDetectataError(
            "Mostra selectata nu este de fapt detectata (predictie != 1)."
        )

    limite = limite_fizice_plauzibile(rezultat.df)
    temp_lo, temp_hi = limite["temperature"]
    press_lo, press_hi = limite["pressure"]

    temp_originala = float(mostra_originala["temperature"])
    press_originala = float(mostra_originala["pressure"])

    mostra_perturbata = mostra_originala.copy()
    predictie_dupa = predictie_inainte
    proba_dupa = proba_inainte
    evaziune_reusita = False
    n_iteratii_folosite = 0
    delta_temp_aplicat = 0.0
    delta_press_aplicat = 0.0

    for i in range(1, max_iteratii + 1):
        delta_temp = pas_perturbare * i
        delta_press = pas_perturbare * i * 0.8  # perturbare usor mai mica pe presiune

        # Perturbare = deplasare catre centrul distributiei normale
        # (scadere, deoarece mostrele de atac au valori medii mai mari),
        # clipuita strict in limitele fizice plauzibile [lo, hi].
        nou_temp = float(np.clip(temp_originala - delta_temp, temp_lo, temp_hi))
        nou_press = float(np.clip(press_originala - delta_press, press_lo, press_hi))

        candidat = mostra_originala.copy()
        candidat["temperature"] = nou_temp
        candidat["pressure"] = nou_press

        X_candidat = pd.DataFrame([candidat])[FEATURE_COLS]
        predictie_candidat = int(model.predict(X_candidat)[0])
        proba_candidat = float(model.predict_proba(X_candidat)[0][1])

        mostra_perturbata = candidat
        predictie_dupa = predictie_candidat
        proba_dupa = proba_candidat
        n_iteratii_folosite = i
        delta_temp_aplicat = temp_originala - nou_temp
        delta_press_aplicat = press_originala - nou_press

        if predictie_candidat == 0:
            evaziune_reusita = True
            break

        # Daca ambele valori au atins deja limita inferioara plauzibila,
        # nu mai are rost sa continuam (perturbari suplimentare ar fi
        # identice) -- oprire onesta, nu bucla inutila.
        if nou_temp <= temp_lo and nou_press <= press_lo:
            break

    return RezultatEvaziuneAdversariala(
        mostra_originala={
            "temperature": temp_originala,
            "pressure": press_originala,
            "plc_status": float(mostra_originala["plc_status"]),
        },
        mostra_perturbata={
            "temperature": float(mostra_perturbata["temperature"]),
            "pressure": float(mostra_perturbata["pressure"]),
            "plc_status": float(mostra_perturbata["plc_status"]),
        },
        predictie_inainte=predictie_inainte,
        predictie_dupa=predictie_dupa,
        proba_atac_inainte=proba_inainte,
        proba_atac_dupa=proba_dupa,
        detectat_inainte=(predictie_inainte == 1),
        detectat_dupa=(predictie_dupa == 1),
        evaziune_reusita=evaziune_reusita,
        n_iteratii_folosite=n_iteratii_folosite,
        delta_temperature=delta_temp_aplicat,
        delta_pressure=delta_press_aplicat,
        limite_temperature=limite["temperature"],
        limite_pressure=limite["pressure"],
        seed=rezultat.seed,
    )


def render_adversarial_eval_tab() -> None:
    """Render Streamlit pentru tab-ul 'Adversarial ML (Evasion Test)'."""
    import plotly.graph_objects as go
    import streamlit as st

    st.header("Adversarial ML — Test de Evaziune (Evasion Attack) pe XGBoost SCADA")
    st.caption(
        "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
        "Testeaza modelul XGBoost REAL din tab-ul 'XGBoost SCADA (ICS)' (JOB 12)."
    )
    st.warning(
        "Perturbarea este MANUALA (nu se foloseste libraria ART) — se scade progresiv, "
        "in pasi mici, din temperature/pressure ale unei mostre de atac reale, in limite "
        "fizice plauzibile derivate din telemetria normala sintetica (percentila 5-95). "
        "Rezultatul detectat inainte/dupa este REAL (din model.predict()/predict_proba()), "
        "nu presupus sau simulat."
    )
    st.info(
        "Scop limitat: rezultatul priveste STRICT vectorul de perturbare testat pe acest "
        "model, NU constituie o dovada de vulnerabilitate a intregului sistem SCADA/Aumovio "
        "sau a altor modele ML din acest POC."
    )

    col_a, col_b = st.columns(2)
    with col_a:
        n_samples = st.slider(
            "Numar mostre dataset (antrenare XGBoost)",
            200,
            5000,
            N_SAMPLES_IMPLICIT,
            step=100,
            key="adv_eval_n",
        )
    with col_b:
        seed = st.number_input(
            "Seed (reproductibilitate)",
            value=RANDOM_SEED_IMPLICIT,
            step=1,
            key="adv_eval_seed",
        )

    rezultat_xgb = antreneaza_xgboost_scada(n_samples=int(n_samples), seed=int(seed))
    st.caption(f"Model XGBoost antrenat — F1 (set de test): {rezultat_xgb.f1:.3f}")

    try:
        rezultat = ruleaza_evaziune_adversariala(rezultat_xgb)
    except NicioMostraDeAtacDetectataError as exc:
        st.error(f"Nu s-a putut rula testul de evaziune: {exc}")
        return

    st.markdown("---")
    st.subheader("Rezultat REAL: detectat inainte vs. dupa perturbare")
    col1, col2, col3 = st.columns(3)
    col1.metric(
        "Detectat INAINTE de perturbare",
        "DA (atac)" if rezultat.detectat_inainte else "NU",
    )
    col2.metric(
        "Detectat DUPA perturbare",
        "DA (atac)" if rezultat.detectat_dupa else "NU",
    )
    col3.metric(
        "Evaziune reusita",
        "DA" if rezultat.evaziune_reusita else "NU (model robust pe acest vector)",
    )

    if rezultat.evaziune_reusita:
        st.error(
            f"Evaziune REUSITA dupa {rezultat.n_iteratii_folosite} iteratii — "
            f"perturbare aplicata: Δtemperature = -{rezultat.delta_temperature:.2f} °C, "
            f"Δpressure = -{rezultat.delta_pressure:.2f} bar. Vulnerabilitate confirmata "
            f"STRICT pentru acest vector/mostra (nu se extrapoleaza la intreg sistemul)."
        )
    else:
        st.success(
            f"Modelul a RAMAS ROBUST dupa {rezultat.n_iteratii_folosite} iteratii de "
            f"perturbare in limitele fizice plauzibile testate "
            f"(temperature in [{rezultat.limite_temperature[0]:.1f}, "
            f"{rezultat.limite_temperature[1]:.1f}] °C, pressure in "
            f"[{rezultat.limite_pressure[0]:.1f}, {rezultat.limite_pressure[1]:.1f}] bar) "
            f"— evaziunea NU a reusit pentru acest vector."
        )

    st.markdown("---")
    st.subheader("Mostra: valori si scor de probabilitate (predict_proba), inainte/dupa")
    df_comparatie = pd.DataFrame(
        [
            {
                "Etapa": "Inainte de perturbare",
                "temperature": rezultat.mostra_originala["temperature"],
                "pressure": rezultat.mostra_originala["pressure"],
                "plc_status": rezultat.mostra_originala["plc_status"],
                "P(atac) - predict_proba": rezultat.proba_atac_inainte,
                "Predictie": "ATAC (1)" if rezultat.predictie_inainte == 1 else "NORMAL (0)",
            },
            {
                "Etapa": "Dupa perturbare",
                "temperature": rezultat.mostra_perturbata["temperature"],
                "pressure": rezultat.mostra_perturbata["pressure"],
                "plc_status": rezultat.mostra_perturbata["plc_status"],
                "P(atac) - predict_proba": rezultat.proba_atac_dupa,
                "Predictie": "ATAC (1)" if rezultat.predictie_dupa == 1 else "NORMAL (0)",
            },
        ]
    )
    st.dataframe(df_comparatie, width="stretch", hide_index=True)

    fig = go.Figure(
        data=[
            go.Bar(
                x=["Inainte de perturbare", "Dupa perturbare"],
                y=[rezultat.proba_atac_inainte, rezultat.proba_atac_dupa],
                marker_color=["#d62728", "#2ca02c" if rezultat.evaziune_reusita else "#d62728"],
                text=[f"{rezultat.proba_atac_inainte:.3f}", f"{rezultat.proba_atac_dupa:.3f}"],
                textposition="auto",
            )
        ]
    )
    fig.add_hline(
        y=0.5,
        line_dash="dash",
        line_color="gray",
        annotation_text="prag decizie (0.5)",
    )
    fig.update_layout(
        title="P(atac) — predict_proba, inainte vs. dupa perturbarea adversariala",
        yaxis_title="P(is_attack=1)",
        yaxis_range=[0, 1],
        showlegend=False,
    )
    st.plotly_chart(fig, width="stretch")
