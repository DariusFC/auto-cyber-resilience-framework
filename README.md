# Automotive Cyber Risk & Threat Modeling — POC academic

Aplicație Streamlit care corelează **UN R155 Annex 5**, **NIS2 / OUG 155-2024**
și **Open FAIR**, cu un model de amenințări pentru SQL injection, prompt
injection (AI/LLM) și risc post-cuantic.

> **Date ilustrative.** Proiect de disertație (Securitate Cibernetică, ULBS).
> Feed-ul de vulnerabilități este **sintetic**; CVE-urile de forma
> `CVE-2026-AUMO-XXX` sunt fictive. Aplicația **nu** procesează date reale de
> producție Aumovio și **nu** constituie omologare UN R155, certificare NIS2,
> test de penetrare sau evaluare a posturii reale de securitate.

---

## Cerințe

- **Python 3.12** (testat pe 3.12.3)
- spațiu suficient pentru dependențele Python, TensorFlow CPU și modelul
  Ollama local (dimensiunea efectivă depinde de platformă și model)

## Instalare și rulare

```bash
# 1. Obține codul
git clone https://github.com/DariusFC/auto-cyber-resilience-framework.git
cd auto-cyber-resilience-framework

# 2. Mediu virtual izolat (recomandat — nu poluează Python-ul de sistem)
python3.12 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 3. Dependențe (versiuni fixate)
pip install -r requirements.txt

# 4. Pornește aplicația
streamlit run app_automotive.py
```

Aplicația se deschide la **http://localhost:8501**.

### Deploy pe Streamlit Community Cloud

Configurația necesară pentru demonstrația completă:

- repository: `DariusFC/auto-cyber-resilience-framework`
- branch: `main`
- main file path: **`app_automotive.py`**
- Python: **3.12**, selectat din **Advanced settings**

Instanța din logul de deploy era configurată cu Python 3.14 și cu entry point-ul
vechi `aumovio_streamlit_app.py`. TensorFlow CPU 2.21 nu este publicat pentru
Python 3.14. Dacă o aplicație Cloud a fost deja creată cu 3.14, versiunea Python
nu poate fi schimbată în loc: instanța trebuie ștearsă și redeployată cu 3.12.

`requirements.txt` permite totuși instalarea pe Python 3.14, fără TensorFlow;
în acest caz tabul Autoencoder explică explicit indisponibilitatea, iar restul
aplicației poate porni. Taburile LLM local necesită Ollama pe loopback și nu vor
avea backend pe Streamlit Community Cloud standard.

### Verificare că totul funcționează

```bash
pytest TESTS/ -q
```

Toate testele trebuie să treacă. Suita acoperă taxonomiile, calculele FAIR,
validarea feed-ului, exporturile și randarea tuturor taburilor.

---

## Ce conține aplicația

| Zonă | Conținut |
|---|---|
| Taxonomii | UN R155 Annex 5 (7 categorii), NIS2 (10 obligații), mapare ATT&CK/CAPEC/CWE/EMB3D |
| Cuantificare risc | Open FAIR cu Monte Carlo + variantă simplificată (probabilitate × impact) |
| Operațional | Feed OSINT sintetic, dashboard semafor CVSS, simulare incidente |
| Threat modeling | SQL injection (CAPEC-66/CWE-89), prompt injection direct/indirect (ATLAS AML.T0051.000/.001), risc post-cuantic (HNDL) |
| ML local | Isolation Forest (ML-IDS) și Random Forest (detecție malware), antrenate local pe date sintetice |
| Livrabile | Export raport `.docx` și prezentare `.pptx` reale |
| JOB 8 / JOB 9 | UAT (checklist + feedback) și export — taburi separate |

---

## Proprietăți verificate

- **Zero apeluri către servicii AI cloud.** Extragerea IOC folosește exclusiv
  Ollama pe loopback local (`127.0.0.1`); restul feed-urilor sunt locale.
- **Fără chei API cloud.** Aplicația nu necesită chei Claude/OpenAI/Gemini.
- **Reproductibilitate controlată.** Calculele și modelele ML folosesc
  seed-uri explicite; răspunsul LLM local este validat strict și nu este
  înlocuit cu rezultate inventate dacă serviciul eșuează.
- **Fără KPI hardcodați.** Toate numerele afișate sunt derivate din date sau calcule vizibile în cod.
- **Identificatori tehnici verificați la sursă oficială** (MITRE CAPEC/CWE/ATLAS/EMB3D, NIST FIPS 203/204/205).

## Ce NU este

- **Nu implementează Zero Trust.** Aplicația nu are autentificare sau
  autorizare. „Fără apeluri externe" înseamnă *izolat/offline*, nu Zero Trust
  (vezi NIST SP 800-207 — Zero Trust cere verificare per-sesiune).
- **Nu este pregătită pentru producție.** A se rula local sau într-un deploy
  POC controlat.

### ⚠️ Atenție la deploy public

Tabul **UAT & Feedback** salvează comentarii libere în `_data/uat_feedback.csv`.
Într-un deploy public **fără autentificare**, acest formular ar colecta text
liber necontrolat. Nu expuneți aplicația public cu colectarea de feedback
activă și nu introduceți date confidențiale sau personale în formular.

Pe hosting cu filesystem efemer (ex. Streamlit Community Cloud), fișierul CSV
**se pierde la fiecare restart** — nu este stocare durabilă.

---

## Structură

```
app_automotive.py        # entry point canonic (NU aumovio_streamlit_app.py)
modules/                 # logica aplicației
TESTS/                   # suită pytest
_data/osint_feed.json    # feed sintetic
_projects/proof/         # rapoarte de audit
runbook.md               # jurnal de proiect
```
