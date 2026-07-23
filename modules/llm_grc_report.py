"""
modules/llm_grc_report.py

Tab "Raport GRC (LLM local)" — genereaza un raport GRC (Governance, Risk,
Compliance) in 4 parti (Notificare NIS2, Impact GDPR, Declaratie EU AI Act,
Certificare CSA2) pornind de la o alerta tehnica (ex. rezultatul unei
predictii XGBoost din `modules/xgboost_scada.py`), folosind un model LLM
mic, rulat LOCAL prin Ollama.

Reutilizeaza STRICT acelasi pattern de apel Ollama ca `modules/llm_ioc_extractor.py`
(JOB 11): acelasi `OLLAMA_URL` (`http://127.0.0.1:11434/api/generate`),
acelasi model implicit (`llama3.2:1b`), `temperature: 0.0`, parsare JSON
stricta prin `urllib.request`/`json` (STRICT stdlib, fara dependenta noua
`requests`) — vezi comentariile din `llm_ioc_extractor.py` pentru discutia
completa despre invarianta "apel LOCAL/loopback, NU conexiune externa".

IMPORTANT — cifrele/termenele NIS2 NU sunt retipărite aici:
Termenul de notificare timpurie (24h) si textul obligatiei NIS2-03 sunt
preluate PRIN IMPORT direct din `modules.nis2.NIS2_OBLIGATIONS` (JOB 4),
nu sunt scrise din nou ca literal in acest modul — daca `nis2.py` se
modifica vreodata, acest raport reflecta automat noua valoare.

IMPORTANT — continut generic/ilustrativ pentru GDPR/AI Act/CSA2:
- Sectiunea GDPR este text GENERIC (nu date personale reale, nu incident
  real) — acest POC nu proceseaza date cu caracter personal.
- Sectiunea EU AI Act (risc ridicat) trebuie justificata de LLM prin
  referire la Feature Importance/XAI din `modules/xgboost_scada.py`
  (rezultat REAL al modelului antrenat, transmis in prompt) — nu e o
  afirmatie goala.
- Sectiunea CSA2 (Cybersecurity Assurance/certificare) foloseste nivelul
  ilustrativ "Ridicat" pentru un MSS (Managed Security Service), conform
  cerintei acestui JOB — nu reprezinta o certificare CSA2 reala obtinuta
  de Aumovio.

Parsare STRICT JSON cu 4 chei asteptate. Daca modelul LLM nu respecta
formatul, se ridica o eroare clara (`RaspunsLLMInvalidError`) — codul NU
inventeaza/completeaza sectiuni de rezerva ale raportului GRC.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Optional

from modules import nis2

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL_FOLOSIT = "llama3.2:1b"
TIMEOUT_SECUNDE = 90

CHEI_ASTEPTATE = (
    "Notificare_NIS2",
    "Impact_GDPR",
    "Declaratie_AI_Act",
    "Certificare_CSA2",
)

# Obligatia NIS2 de notificare timpurie (24h) — preluata prin import direct
# din modules.nis2, NU retipărita ca literal separat.
_NIS2_NOTIFICARE_TIMPURIE = next(
    ob for ob in nis2.NIS2_OBLIGATIONS if ob.id == "NIS2-03"
)

ASSURANCE_LEVEL_CSA2 = "Ridicat"


class OllamaIndisponibilError(RuntimeError):
    """Ridicata cand serviciul Ollama local nu raspunde (nu e pornit, timeout etc.)."""


class RaspunsLLMInvalidError(RuntimeError):
    """
    Ridicata cand raspunsul modelului NU este un JSON valid cu exact cheile
    asteptate. NU se inventeaza/completeaza sectiuni de rezerva ale
    raportului GRC in acest caz — apelantul trebuie sa afiseze/trateze
    explicit eroarea.
    """


@dataclass
class RezultatRaportGRC:
    """Rezultatul unei generari reusite de raport GRC (JSON valid, parsat)."""
    notificare_nis2: str
    impact_gdpr: str
    declaratie_ai_act: str
    certificare_csa2: str
    raspuns_brut: str
    model: str


def construieste_system_prompt() -> str:
    """
    Construieste system prompt-ul strict pentru raportul GRC in 4 parti.

    Termenul NIS2 (24h) e injectat DIN `modules.nis2` (import), nu scris ca
    o cifra noua aici — daca definitia se schimba in `nis2.py`, prompt-ul
    se actualizeaza automat.
    """
    return (
        "Esti un asistent GRC (Governance, Risk, Compliance) pentru un POC "
        "academic de securitate cibernetica auto/OT. Primesti o ALERTA TEHNICA "
        "(rezultatul unei predictii ML pe telemetrie OT/SCADA) si trebuie sa "
        "generezi un raport GRC ilustrativ, STRICT ca obiect JSON cu EXACT "
        "cheile: 'Notificare_NIS2', 'Impact_GDPR', 'Declaratie_AI_Act', "
        "'Certificare_CSA2'. Nu adauga text in afara JSON-ului.\n\n"
        "Continutul fiecarei chei (text, in limba romana):\n"
        f"1. Notificare_NIS2: mentioneaza explicit obligatia NIS2 "
        f"'{_NIS2_NOTIFICARE_TIMPURIE.titlu}' si termenul ei indicativ "
        f"'{_NIS2_NOTIFICARE_TIMPURIE.termen_indicativ}' (nu inventa alt termen).\n"
        "2. Impact_GDPR: text GENERIC despre posibilul impact asupra datelor "
        "cu caracter personal, fara a inventa date reale/incidente reale.\n"
        "3. Declaratie_AI_Act: declara sistemul ca fiind de RISC RIDICAT "
        "conform EU AI Act si justifica aceasta clasificare folosind EXPLICIT "
        "Feature Importance/XAI (explicabilitatea modelului) primita in alerta.\n"
        f"4. Certificare_CSA2: mentioneaza Assurance Level '{ASSURANCE_LEVEL_CSA2}' "
        "pentru un MSS (Managed Security Service).\n"
    )


def formateaza_alerta_tehnica(alerta: dict) -> str:
    """
    Formateaza alerta tehnica (ex. rezultatul unei predictii XGBoost din
    `modules/xgboost_scada.py`) ca text de prompt pentru LLM. Nu modifica
    valorile primite — doar le serializeaza lizibil.
    """
    linii = ["Alerta tehnica (rezultat real al unui model ML antrenat):"]
    for cheie, valoare in alerta.items():
        linii.append(f"- {cheie}: {valoare}")
    return "\n".join(linii)


def interogheaza_ollama(
    prompt_utilizator: str,
    system_prompt: Optional[str] = None,
    model: str = MODEL_FOLOSIT,
    timeout: int = TIMEOUT_SECUNDE,
) -> str:
    """
    Trimite un request HTTP POST catre Ollama LOCAL (LOOPBACK
    `http://127.0.0.1:11434/api/generate`, nicio conexiune la internet) si
    returneaza textul brut al raspunsului (`response`).

    Pattern identic cu `modules/llm_ioc_extractor.interogheaza_ollama`:
    `temperature: 0.0`, `format: "json"`. Ridica `OllamaIndisponibilError`
    daca serviciul nu raspunde — NU incearca sa "ghiceasca" un raspuns.
    """
    if system_prompt is None:
        system_prompt = construieste_system_prompt()

    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt_utilizator,
            "system": system_prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0, "num_predict": 768},
        }
    ).encode("utf-8")

    request = urllib.request.Request(
        OLLAMA_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=timeout) as raspuns_http:
            corp_raspuns = json.loads(raspuns_http.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise OllamaIndisponibilError(
            "Serviciul Ollama local (http://127.0.0.1:11434) nu a raspuns. "
            "Verifica daca ruleaza 'ollama serve' si daca modelul "
            f"'{model}' este descarcat ('ollama pull {model}'). "
            f"Detaliu eroare: {exc}"
        ) from exc
    except json.JSONDecodeError as exc:
        raise OllamaIndisponibilError(
            f"Raspunsul HTTP de la Ollama nu este JSON valid: {exc}"
        ) from exc

    if "response" not in corp_raspuns:
        raise OllamaIndisponibilError(
            "Raspunsul Ollama nu contine campul asteptat 'response': "
            f"{corp_raspuns}"
        )

    return str(corp_raspuns["response"])


def parseaza_raspuns_grc(raspuns_brut: str, model: str = MODEL_FOLOSIT) -> RezultatRaportGRC:
    """
    Parseaza STRICT raspunsul brut al modelului ca JSON cu EXACT cele 4
    chei asteptate. Daca raspunsul nu este JSON valid, nu este un obiect,
    sau ii lipseste cel putin o cheie, ridica `RaspunsLLMInvalidError` cu
    mesaj clar — NU se returneaza/inventeaza un raport partial de rezerva.
    """
    try:
        continut = json.loads(raspuns_brut)
    except json.JSONDecodeError as exc:
        raise RaspunsLLMInvalidError(
            "Raspunsul modelului LLM nu este JSON valid — modelul nu a "
            f"respectat formatul cerut de system prompt. Raspuns brut: "
            f"{raspuns_brut!r}. Detaliu eroare parsare: {exc}"
        ) from exc

    if not isinstance(continut, dict):
        raise RaspunsLLMInvalidError(
            "Raspunsul modelului LLM este JSON valid, dar nu este un obiect "
            f"(dict) cum cere system prompt-ul. Raspuns brut: {raspuns_brut!r}"
        )

    chei_lipsa = [cheie for cheie in CHEI_ASTEPTATE if cheie not in continut]
    if chei_lipsa:
        raise RaspunsLLMInvalidError(
            f"Raspunsul JSON al modelului nu contine cheile asteptate {chei_lipsa}. "
            f"Raspuns brut: {raspuns_brut!r}"
        )

    return RezultatRaportGRC(
        notificare_nis2=str(continut["Notificare_NIS2"]),
        impact_gdpr=str(continut["Impact_GDPR"]),
        declaratie_ai_act=str(continut["Declaratie_AI_Act"]),
        certificare_csa2=str(continut["Certificare_CSA2"]),
        raspuns_brut=raspuns_brut,
        model=model,
    )


def genereaza_raport_grc(alerta: dict, model: str = MODEL_FOLOSIT) -> RezultatRaportGRC:
    """
    Pipeline complet: formateaza alerta tehnica, trimite prompt-ul catre
    Ollama local (system prompt strict, in 4 parti) si parseaza STRICT
    raspunsul. Propaga `OllamaIndisponibilError` (serviciu oprit) si
    `RaspunsLLMInvalidError` (format gresit) fara a le ascunde sau a
    inlocui raportul cu continut inventat.
    """
    prompt_utilizator = formateaza_alerta_tehnica(alerta)
    raspuns_brut = interogheaza_ollama(
        prompt_utilizator=prompt_utilizator,
        system_prompt=construieste_system_prompt(),
        model=model,
    )
    return parseaza_raspuns_grc(raspuns_brut, model=model)


def render_llm_grc_report_tab() -> None:
    """Render Streamlit pentru tab-ul 'Raport GRC (LLM local)'."""
    import streamlit as st

    from modules.xgboost_scada import antreneaza_xgboost_scada, coreleaza_cu_attack_ics

    st.header("Raport GRC — LLM local (Ollama), pe baza alertei XGBoost SCADA")
    st.caption(
        "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
        "Nu se folosesc si nu se afiseaza date reale de productie Aumovio."
    )
    st.info(
        f"Apelul catre modelul LLM (`{MODEL_FOLOSIT}`) se face LOCAL, prin "
        "loopback (`http://127.0.0.1:11434`) — niciun pachet nu paraseste "
        "aceasta masina. Ollama este un PROCES/SERVICIU separat "
        "('ollama serve'); daca nu ruleaza, generarea raportului esueaza "
        "explicit mai jos, fara continut inventat de rezerva."
    )

    alerta_sesiune = st.session_state.get("xgb_scada_ultima_predictie")
    if alerta_sesiune is None:
        st.warning(
            "Nicio predictie XGBoost SCADA disponibila inca in aceasta sesiune. "
            "Foloseste mai intai tab-ul 'XGBoost SCADA (ICS)' (buton 'Prezice') "
            "pentru a genera o alerta tehnica reala pe care sa se bazeze raportul GRC."
        )
        return

    if alerta_sesiune["predictie_is_attack"] == 0:
        st.info(
            "Ultima predictie XGBoost SCADA din sesiune este NORMALA (is_attack=0) — "
            "raportul GRC de mai jos ramane util ca demonstratie, dar in mod normal "
            "un raport de incident se genereaza doar la o alerta de atac (is_attack=1)."
        )

    rezultat_model = antreneaza_xgboost_scada()
    feature_importance_text = ", ".join(
        f"{feat}={imp:.3f}" for feat, imp in rezultat_model.feature_importances.items()
    )

    alerta = dict(alerta_sesiune)
    alerta["feature_importance_xgboost"] = feature_importance_text
    alerta["tehnici_attack_ics_corelate"] = ", ".join(
        m.attack_ics for m in coreleaza_cu_attack_ics() if m.attack_ics != "-"
    )

    with st.expander("Alerta tehnica trimisa catre LLM (input)", expanded=True):
        st.json(alerta)

    if st.button(
        "Genereaza raport GRC (apel Ollama local)",
        type="primary",
        key="llm_grc_genereaza_button",
    ):
        with st.spinner(f"Se interogheaza modelul local '{MODEL_FOLOSIT}' (Ollama)..."):
            try:
                rezultat = genereaza_raport_grc(alerta)
            except OllamaIndisponibilError as exc:
                st.error(
                    "Serviciul Ollama local nu a raspuns — nu se poate genera "
                    f"raportul GRC in acest moment.\n\nDetaliu: {exc}"
                )
                return
            except RaspunsLLMInvalidError as exc:
                st.error(
                    "Modelul LLM local a raspuns, dar NU in formatul JSON strict "
                    f"cerut — nu se inventeaza sectiuni de raport de rezerva.\n\nDetaliu: {exc}"
                )
                return

        st.success(f"Raport GRC generat (model local: {rezultat.model}).")

        st.subheader("1. Notificare NIS2 (24h)")
        st.write(rezultat.notificare_nis2)

        st.subheader("2. Impact GDPR")
        st.write(rezultat.impact_gdpr)

        st.subheader("3. Declaratie EU AI Act")
        st.write(rezultat.declaratie_ai_act)

        st.subheader("4. Certificare CSA2")
        st.write(rezultat.certificare_csa2)

        with st.expander("Raspuns JSON brut al modelului"):
            st.code(rezultat.raspuns_brut, language="json")
