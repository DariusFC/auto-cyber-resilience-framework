"""
modules/llm_ioc_extractor.py

Tab "Extractie IOC (LLM local)" — extrage Indicatori de Compromitere (IOC:
IP malitios, hash malware, domenii) dintr-un raport CTI STATIC/ilustrativ,
folosind un model LLM mic, rulat LOCAL prin Ollama.

IMPORTANT — apel LOCAL (loopback), NU conexiune externa la internet:
Functia `interogheaza_ollama(...)` trimite un request HTTP catre
`http://127.0.0.1:11434/api/generate` — adresa de LOOPBACK a masinii curente
(127.0.0.1 = "acest calculator"), nu un server extern de pe internet. Niciun
pachet nu paraseste masina in acest apel. Aceasta pastreaza invarianta
"zero conexiuni EXTERNE (internet)" a restului proiectului (vezi `ml_ids.py`,
`malware_ml.py` — date sintetice locale, fara scraping live).

Ceea ce NU se pastreaza insa este invarianta "zero proces extern": Ollama
este un SERVICIU separat (server HTTP local, proces `ollama serve`), care
trebuie sa ruleze pe aceeasi masina pentru ca acest modul sa functioneze.
Daca serviciul Ollama nu ruleaza, functia ridica o eroare clara
(`OllamaIndisponibilError`) — codul nu inventeaza IOC-uri de rezerva.

Model folosit efectiv: `llama3.2:1b` (verificat empiric in acest mediu —
`ollama pull llama3.2:1b` a reusit, ~1.3GB pe disc; masina are RAM foarte
limitat pentru inferenta LLM locala, ~2-2.6GB liberi si fara GPU, dar
`llama3.2:1b` a raspuns corect si suficient de rapid la testele empirice
efectuate in timpul dezvoltarii — nu a fost necesar fallback la un model
si mai mic (ex. `qwen2.5:0.5b`).

Dependinte: STRICT stdlib (`urllib.request`, `json`) — NU se adauga
dependenta noua `requests`, care nu figureaza in `requirements.txt`.

Raportul CTI folosit este text STATIC, scris manual pentru acest POC
(IP/hash/domeniu FICTIVE — IP-ul e din blocul TEST-NET-2 rezervat de RFC
5737 pentru documentatie, domeniul e sub `.example.com`, rezervat de RFC
2606) — NU provine dintr-un scraping live al vreunui feed real (AlienVault
OTX sau altul).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL_FOLOSIT = "llama3.2:1b"
TIMEOUT_SECUNDE = 60

SYSTEM_PROMPT = (
    "Raspunde DOAR cu un obiect JSON valid cu cheile 'IP_Malitios', "
    "'Hash_Malware', 'Domenii'. Nu adauga text suplimentar."
)

CHEI_ASTEPTATE = ("IP_Malitios", "Hash_Malware", "Domenii")

# Raport CTI STATIC, ilustrativ (sintetic, scris pentru acest POC).
# IP: bloc TEST-NET-2 (RFC 5737, rezervat documentatiei, nu rutabil public).
# Domeniu: subdomeniu ".example.com" (RFC 2606, rezervat documentatiei).
# Hash: SHA-256 valid ca format, dar fara asociere reala cu vreun malware.
RAPORT_CTI_ILUSTRATIV = """\
In cursul investigatiei unui incident recent, echipa CSIRT a identificat
trafic de tip command-and-control (C2) provenit de la adresa IP
198.51.100.23, asociata intr-un raport intern cu o campanie ilustrativa de
tip botnet. Payload-ul livrat pe statiile compromise avea hash-ul SHA-256
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855, identificat
prin analiza statica a fisierului executabil.

Analiza traficului de retea a aratat ca statiile afectate contactau periodic
domeniul malicious-update-service.example.com, aparent deghizat ca serviciu
legitim de actualizare software, pentru exfiltrarea unor date de
configuratie. Echipa recomanda blocarea IP-ului si domeniului mentionate la
nivel de firewall/DNS si scanarea suplimentara a statiilor pentru hash-ul
identificat.

NOTA: acest raport este in intregime SINTETIC/ILUSTRATIV, scris manual
pentru un POC academic — IP-ul si domeniul sunt din blocuri rezervate
documentatiei (RFC 5737 / RFC 2606), nu apartin unei infrastructuri reale.
"""


class OllamaIndisponibilError(RuntimeError):
    """Ridicata cand serviciul Ollama local nu raspunde (nu e pornit, timeout etc.)."""


class RaspunsLLMInvalidError(RuntimeError):
    """
    Ridicata cand raspunsul modelului NU este un JSON valid cu exact cheile
    asteptate. NU se inventeaza IOC-uri de rezerva in acest caz — apelantul
    trebuie sa afiseze/trateze explicit eroarea.
    """


@dataclass
class RezultatExtractieIOC:
    """Rezultatul unei extractii IOC reusite (JSON valid, parsat)."""
    ip_malitios: object
    hash_malware: object
    domenii: object
    raspuns_brut: str
    model: str


def interogheaza_ollama(
    prompt_utilizator: str,
    system_prompt: str = SYSTEM_PROMPT,
    model: str = MODEL_FOLOSIT,
    timeout: int = TIMEOUT_SECUNDE,
) -> str:
    """
    Trimite un request HTTP POST catre Ollama LOCAL (LOOPBACK
    `http://127.0.0.1:11434/api/generate`, nicio conexiune la internet) si
    returneaza textul brut al raspunsului (`response`).

    Foloseste `temperature: 0.0` (raspuns cat mai determinist) si
    `format: "json"` (constrange Ollama sa produca text JSON sintactic
    valid — parsarea semantica a cheilor ramane in continuare
    responsabilitatea `extrage_ioc_din_raport`).

    Ridica `OllamaIndisponibilError` daca serviciul nu raspunde (conexiune
    refuzata, timeout, eroare HTTP) — NU incearca sa "ghiceasca" un raspuns.
    """
    payload = json.dumps(
        {
            "model": model,
            "prompt": prompt_utilizator,
            "system": system_prompt,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.0, "num_predict": 512},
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


def parseaza_raspuns_ioc(raspuns_brut: str, model: str = MODEL_FOLOSIT) -> RezultatExtractieIOC:
    """
    Parseaza STRICT raspunsul brut al modelului ca JSON cu EXACT cheile
    asteptate (`IP_Malitios`, `Hash_Malware`, `Domenii`).

    Daca raspunsul nu este JSON valid, NU este un obiect (dict), sau ii
    lipseste cel putin o cheie asteptata, ridica `RaspunsLLMInvalidError`
    cu un mesaj clar — NU se returneaza/inventeaza un rezultat partial sau
    de rezerva.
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

    return RezultatExtractieIOC(
        ip_malitios=continut["IP_Malitios"],
        hash_malware=continut["Hash_Malware"],
        domenii=continut["Domenii"],
        raspuns_brut=raspuns_brut,
        model=model,
    )


def extrage_ioc_din_raport(
    raport_cti: str = RAPORT_CTI_ILUSTRATIV,
    model: str = MODEL_FOLOSIT,
) -> RezultatExtractieIOC:
    """
    Pipeline complet: trimite raportul CTI catre Ollama local (system prompt
    strict JSON) si parseaza STRICT raspunsul. Propaga `OllamaIndisponibilError`
    (serviciu oprit) si `RaspunsLLMInvalidError` (format gresit) fara a le
    ascunde sau a inlocui rezultatul cu IOC-uri de rezerva.
    """
    prompt_utilizator = f"Raport CTI:\n{raport_cti}"
    raspuns_brut = interogheaza_ollama(
        prompt_utilizator=prompt_utilizator,
        system_prompt=SYSTEM_PROMPT,
        model=model,
    )
    return parseaza_raspuns_ioc(raspuns_brut, model=model)


def render_llm_ioc_tab() -> None:
    """Render Streamlit pentru tab-ul 'Extractie IOC (LLM local)'."""
    import streamlit as st

    st.header("Extractie IOC — LLM local (Ollama)")
    st.caption(
        "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
        "Nu se folosesc si nu se afiseaza date reale de productie Aumovio."
    )
    st.warning(
        "Raportul CTI de mai jos este STATIC/SINTETIC, scris manual pentru acest "
        "POC — NU provine dintr-un feed real (AlienVault OTX sau altul). "
        "IP-ul si domeniul folosesc blocuri rezervate documentatiei (RFC "
        "5737 / RFC 2606)."
    )
    st.info(
        f"Apelul catre modelul LLM (`{MODEL_FOLOSIT}`) se face LOCAL, prin "
        "loopback (`http://127.0.0.1:11434`) — niciun pachet nu paraseste "
        "aceasta masina. Ollama este insa un PROCES/SERVICIU separat "
        "('ollama serve'); daca nu ruleaza, extractia esueaza explicit mai "
        "jos, fara IOC-uri inventate de rezerva."
    )

    with st.expander("Raport CTI ilustrativ folosit ca intrare", expanded=True):
        st.text(RAPORT_CTI_ILUSTRATIV)

    if st.button(
        "Extrage IOC din raport (apel Ollama local)",
        type="primary",
        key="llm_ioc_extrage_button",
    ):
        with st.spinner(f"Se interogheaza modelul local '{MODEL_FOLOSIT}' (Ollama)..."):
            try:
                rezultat = extrage_ioc_din_raport()
            except OllamaIndisponibilError as exc:
                st.error(
                    "Serviciul Ollama local nu a raspuns — nu se poate face "
                    f"extractia IOC in acest moment.\n\nDetaliu: {exc}"
                )
                return
            except RaspunsLLMInvalidError as exc:
                st.error(
                    "Modelul LLM local a raspuns, dar NU in formatul JSON strict "
                    f"cerut — nu se inventeaza IOC-uri de rezerva.\n\nDetaliu: {exc}"
                )
                return

        st.success(f"Extractie reusita (model local: {rezultat.model}).")
        col1, col2, col3 = st.columns(3)
        col1.metric("IP Malitios", str(rezultat.ip_malitios))
        col2.metric("Hash Malware", str(rezultat.hash_malware)[:20] + "...")
        col3.metric("Domenii", str(rezultat.domenii))

        with st.expander("Raspuns JSON brut al modelului"):
            st.code(rezultat.raspuns_brut, language="json")
