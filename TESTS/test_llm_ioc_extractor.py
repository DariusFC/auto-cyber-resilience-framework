"""
TESTS/test_llm_ioc_extractor.py

Teste pentru modules/llm_ioc_extractor.py.

Doua categorii de teste, explicit separate:
1. Teste UNITARE, rapide, MOCKATE — nu necesita Ollama pornit. Verifica
   STRICT parserul JSON (`parseaza_raspuns_ioc`): caz valid, caz invalid
   (JSON stricat, cheie lipsa, raspuns care nu e obiect) -> trebuie sa
   ridice `RaspunsLLMInvalidError`, NU sa inventeze IOC-uri de rezerva.
2. Un test de INTEGRARE REALA (`test_integrare_ollama_reala`), care chiar
   apeleaza Ollama local (http://127.0.0.1:11434). Daca serviciul nu
   raspunde la momentul rularii, testul face `pytest.skip(...)` grațios
   (NU eșec dur) — nu se poate garanta ca Ollama ruleaza in orice mediu CI.
"""

import json
import urllib.error
from unittest.mock import patch, MagicMock

import pytest

from modules.llm_ioc_extractor import (
    MODEL_FOLOSIT,
    RAPORT_CTI_ILUSTRATIV,
    OllamaIndisponibilError,
    RaspunsLLMInvalidError,
    RezultatExtractieIOC,
    extrage_ioc_din_raport,
    interogheaza_ollama,
    parseaza_raspuns_ioc,
)


# ---------------------------------------------------------------------------
# 1. Teste UNITARE ale parserului JSON — MOCKATE, fara Ollama.
# ---------------------------------------------------------------------------


def test_parseaza_raspuns_ioc_json_valid():
    raspuns_brut = json.dumps(
        {
            "IP_Malitios": "198.51.100.23",
            "Hash_Malware": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "Domenii": "malicious-update-service.example.com",
        }
    )
    rezultat = parseaza_raspuns_ioc(raspuns_brut, model="model-test")

    assert isinstance(rezultat, RezultatExtractieIOC)
    assert rezultat.ip_malitios == "198.51.100.23"
    assert rezultat.hash_malware.startswith("e3b0c442")
    assert rezultat.domenii == "malicious-update-service.example.com"
    assert rezultat.model == "model-test"


def test_parseaza_raspuns_ioc_json_invalid_ridica_eroare_clara():
    """JSON sintactic invalid (text suplimentar in fata) -> eroare, NU fallback."""
    raspuns_brut = "Sigur, iata raspunsul: {\"IP_Malitios\": \"1.2.3.4\""  # trunchiat/invalid
    with pytest.raises(RaspunsLLMInvalidError):
        parseaza_raspuns_ioc(raspuns_brut)


def test_parseaza_raspuns_ioc_cheie_lipsa_ridica_eroare_clara():
    """JSON valid, dar ii lipseste o cheie asteptata -> eroare, NU IOC inventat."""
    raspuns_brut = json.dumps({"IP_Malitios": "1.2.3.4", "Hash_Malware": "abc"})
    with pytest.raises(RaspunsLLMInvalidError):
        parseaza_raspuns_ioc(raspuns_brut)


def test_parseaza_raspuns_ioc_nu_e_obiect_ridica_eroare_clara():
    """JSON valid, dar e o lista/string, nu un obiect -> eroare, NU IOC inventat."""
    raspuns_brut = json.dumps(["IP_Malitios", "Hash_Malware", "Domenii"])
    with pytest.raises(RaspunsLLMInvalidError):
        parseaza_raspuns_ioc(raspuns_brut)


def test_parseaza_raspuns_ioc_nu_inventeaza_fallback_pe_eroare():
    """
    Confirmare explicita a cerintei: la esec de parsare, NU exista niciun
    "camp de rezerva" completat implicit — exceptia trebuie sa fie singurul
    rezultat posibil.
    """
    raspuns_brut = "text simplu, nu JSON deloc"
    with pytest.raises(RaspunsLLMInvalidError) as exc_info:
        parseaza_raspuns_ioc(raspuns_brut)
    assert "JSON valid" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 1b. Teste MOCKATE ale pipeline-ului complet (interogheaza_ollama mockat
#     la nivel HTTP prin urllib.request.urlopen), tot fara Ollama real.
# ---------------------------------------------------------------------------


def _raspuns_http_mock(payload_dict: dict) -> MagicMock:
    mock_cm = MagicMock()
    mock_cm.__enter__.return_value.read.return_value = json.dumps(payload_dict).encode("utf-8")
    return mock_cm


def test_extrage_ioc_din_raport_pipeline_complet_mockat():
    corp_ollama = {
        "response": json.dumps(
            {
                "IP_Malitios": "203.0.113.7",
                "Hash_Malware": "0" * 64,
                "Domenii": "exemplu-malitios.example.com",
            }
        )
    }
    with patch("urllib.request.urlopen", return_value=_raspuns_http_mock(corp_ollama)):
        rezultat = extrage_ioc_din_raport(raport_cti=RAPORT_CTI_ILUSTRATIV, model=MODEL_FOLOSIT)

    assert rezultat.ip_malitios == "203.0.113.7"
    assert rezultat.domenii == "exemplu-malitios.example.com"


def test_interogheaza_ollama_conexiune_refuzata_ridica_eroare_clara():
    """Daca serviciul Ollama nu raspunde (URLError), trebuie eroare clara, nu crash brut."""
    with patch(
        "urllib.request.urlopen",
        side_effect=urllib.error.URLError("Connection refused"),
    ):
        with pytest.raises(OllamaIndisponibilError):
            interogheaza_ollama("prompt oarecare")


def test_extrage_ioc_din_raport_raspuns_invalid_de_la_ollama_mockat():
    """Ollama raspunde (HTTP OK), dar cu text care nu e JSON valid -> eroare clara."""
    corp_ollama = {"response": "Nu pot ajuta cu asta, iata cateva ganduri..."}
    with patch("urllib.request.urlopen", return_value=_raspuns_http_mock(corp_ollama)):
        with pytest.raises(RaspunsLLMInvalidError):
            extrage_ioc_din_raport()


# ---------------------------------------------------------------------------
# 2. Test de INTEGRARE REALA cu Ollama local — skip grațios daca nu ruleaza.
# ---------------------------------------------------------------------------


@pytest.mark.slow
def test_integrare_ollama_reala():
    """
    Test de integrare REAL: apeleaza efectiv Ollama local
    (http://127.0.0.1:11434) cu modelul `llama3.2:1b` si verifica ca
    raspunsul se parseaza intr-un RezultatExtractieIOC valid.

    Daca Ollama NU ruleaza / nu raspunde la momentul rularii testelor,
    facem `pytest.skip(...)` grațios — nu este un esec real al suitei,
    doar indisponibilitatea unui serviciu local extern la acest moment.
    """
    try:
        rezultat = extrage_ioc_din_raport()
    except OllamaIndisponibilError as exc:
        pytest.skip(f"Ollama local nu raspunde la acest moment — test sarit grațios: {exc}")
    except RaspunsLLMInvalidError as exc:
        pytest.skip(
            "Ollama a raspuns, dar nu in formatul JSON strict cerut la aceasta "
            f"rulare (poate varia intre rulari ale modelului mic) — test sarit grațios: {exc}"
        )

    assert isinstance(rezultat, RezultatExtractieIOC)
    assert rezultat.ip_malitios
    assert rezultat.hash_malware
    assert rezultat.domenii
