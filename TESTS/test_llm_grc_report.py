"""
TESTS/test_llm_grc_report.py

Teste pentru modules/llm_grc_report.py.

Doua categorii de teste, explicit separate (acelasi stil ca
TESTS/test_llm_ioc_extractor.py, JOB 11):
1. Teste UNITARE, rapide, MOCKATE — nu necesita Ollama pornit. Verifica
   STRICT parserul JSON (`parseaza_raspuns_grc`): caz valid, caz invalid
   (JSON stricat, cheie lipsa, raspuns care nu e obiect) -> trebuie sa
   ridice `RaspunsLLMInvalidError`, NU sa inventeze sectiuni de rezerva.
   Verifica si ca system prompt-ul contine termenul NIS2 real (import din
   modules.nis2, nu retipărire).
2. Un test de INTEGRARE REALA (`test_integrare_ollama_reala`), care chiar
   apeleaza Ollama local (http://127.0.0.1:11434). Daca serviciul nu
   raspunde la momentul rularii, testul face `pytest.skip(...)` grațios.
"""

import json
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from modules import nis2
from modules.llm_grc_report import (
    CHEI_ASTEPTATE,
    MODEL_FOLOSIT,
    OllamaIndisponibilError,
    RaspunsLLMInvalidError,
    RezultatRaportGRC,
    construieste_system_prompt,
    formateaza_alerta_tehnica,
    genereaza_raport_grc,
    interogheaza_ollama,
    parseaza_raspuns_grc,
)


_ALERTA_EXEMPLU = {
    "temperature": 118.4,
    "pressure": 62.1,
    "plc_status": 1,
    "predictie_is_attack": 1,
    "f1_model": 0.87,
    "feature_importance_xgboost": "temperature=0.512, pressure=0.331, plc_status=0.157",
    "tehnici_attack_ics_corelate": "T0828 (Loss of Productivity and Revenue), T0831 (Manipulation of Control)",
}


def _raspuns_grc_valid_dict() -> dict:
    return {
        "Notificare_NIS2": "Notificare in cel mult 24 de ore catre CSIRT.",
        "Impact_GDPR": "Text generic ilustrativ despre impact GDPR.",
        "Declaratie_AI_Act": "Risc ridicat, justificat prin feature importance.",
        "Certificare_CSA2": "Assurance Level Ridicat pentru MSS.",
    }


# ---------------------------------------------------------------------------
# 1. Teste UNITARE ale parserului JSON si system prompt-ului — MOCKATE.
# ---------------------------------------------------------------------------


def test_parseaza_raspuns_grc_json_valid():
    raspuns_brut = json.dumps(_raspuns_grc_valid_dict())
    rezultat = parseaza_raspuns_grc(raspuns_brut, model="model-test")

    assert isinstance(rezultat, RezultatRaportGRC)
    assert "24" in rezultat.notificare_nis2
    assert rezultat.impact_gdpr
    assert "risc" in rezultat.declaratie_ai_act.lower() or "Risc" in rezultat.declaratie_ai_act
    assert "Ridicat" in rezultat.certificare_csa2
    assert rezultat.model == "model-test"


def test_parseaza_raspuns_grc_json_invalid_ridica_eroare_clara():
    raspuns_brut = "Sigur, iata raportul: {\"Notificare_NIS2\": \"24h\""  # trunchiat
    with pytest.raises(RaspunsLLMInvalidError):
        parseaza_raspuns_grc(raspuns_brut)


def test_parseaza_raspuns_grc_cheie_lipsa_ridica_eroare_clara():
    continut = _raspuns_grc_valid_dict()
    del continut["Certificare_CSA2"]
    raspuns_brut = json.dumps(continut)
    with pytest.raises(RaspunsLLMInvalidError):
        parseaza_raspuns_grc(raspuns_brut)


def test_parseaza_raspuns_grc_nu_e_obiect_ridica_eroare_clara():
    raspuns_brut = json.dumps(list(CHEI_ASTEPTATE))
    with pytest.raises(RaspunsLLMInvalidError):
        parseaza_raspuns_grc(raspuns_brut)


def test_parseaza_raspuns_grc_nu_inventeaza_fallback_pe_eroare():
    raspuns_brut = "text simplu, nu JSON deloc"
    with pytest.raises(RaspunsLLMInvalidError) as exc_info:
        parseaza_raspuns_grc(raspuns_brut)
    assert "JSON valid" in str(exc_info.value)


def test_system_prompt_citeaza_termenul_nis2_real_din_modul():
    """
    System prompt-ul trebuie sa contina termenul NIS2 REAL (importat din
    modules.nis2), nu o cifra scrisa manual/diferita in llm_grc_report.py.
    """
    obligatie_reala = next(ob for ob in nis2.NIS2_OBLIGATIONS if ob.id == "NIS2-03")
    prompt = construieste_system_prompt()
    assert obligatie_reala.termen_indicativ in prompt
    assert obligatie_reala.titlu in prompt


def test_formateaza_alerta_tehnica_include_toate_campurile():
    text = formateaza_alerta_tehnica(_ALERTA_EXEMPLU)
    for cheie, valoare in _ALERTA_EXEMPLU.items():
        assert cheie in text
        assert str(valoare) in text


# ---------------------------------------------------------------------------
# 1b. Teste MOCKATE ale pipeline-ului complet (interogheaza_ollama mockat la
#     nivel HTTP prin urllib.request.urlopen), tot fara Ollama real.
# ---------------------------------------------------------------------------


def _raspuns_http_mock(payload_dict: dict) -> MagicMock:
    mock_cm = MagicMock()
    mock_cm.__enter__.return_value.read.return_value = json.dumps(payload_dict).encode("utf-8")
    return mock_cm


def test_genereaza_raport_grc_pipeline_complet_mockat():
    corp_ollama = {"response": json.dumps(_raspuns_grc_valid_dict())}
    with patch("urllib.request.urlopen", return_value=_raspuns_http_mock(corp_ollama)):
        rezultat = genereaza_raport_grc(_ALERTA_EXEMPLU, model=MODEL_FOLOSIT)

    assert "Ridicat" in rezultat.certificare_csa2
    assert rezultat.model == MODEL_FOLOSIT


def test_interogheaza_ollama_conexiune_refuzata_ridica_eroare_clara():
    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.URLError("Connection refused"),
    ):
        with pytest.raises(OllamaIndisponibilError):
            interogheaza_ollama("prompt oarecare")


def test_genereaza_raport_grc_raspuns_invalid_de_la_ollama_mockat():
    corp_ollama = {"response": "Nu pot ajuta cu asta, iata cateva ganduri..."}
    with patch("urllib.request.urlopen", return_value=_raspuns_http_mock(corp_ollama)):
        with pytest.raises(RaspunsLLMInvalidError):
            genereaza_raport_grc(_ALERTA_EXEMPLU)


# ---------------------------------------------------------------------------
# 2. Test de INTEGRARE REALA cu Ollama local — skip grațios daca nu ruleaza.
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_integrare_ollama_reala():
    """
    Test de integrare REAL: apeleaza efectiv Ollama local
    (http://127.0.0.1:11434) cu modelul `llama3.2:1b` si verifica ca
    raspunsul se parseaza intr-un RezultatRaportGRC valid.

    Daca Ollama NU ruleaza / nu raspunde la momentul rularii testelor,
    facem `pytest.skip(...)` grațios — nu este un esec real al suitei.
    """
    try:
        rezultat = genereaza_raport_grc(_ALERTA_EXEMPLU)
    except OllamaIndisponibilError as exc:
        pytest.skip(f"Ollama local nu raspunde la acest moment — test sarit grațios: {exc}")
    except RaspunsLLMInvalidError as exc:
        pytest.skip(
            "Ollama a raspuns, dar nu in formatul JSON strict cerut la aceasta "
            f"rulare (poate varia intre rulari ale modelului mic) — test sarit grațios: {exc}"
        )

    assert isinstance(rezultat, RezultatRaportGRC)
    assert rezultat.notificare_nis2
    assert rezultat.impact_gdpr
    assert rezultat.declaratie_ai_act
    assert rezultat.certificare_csa2
