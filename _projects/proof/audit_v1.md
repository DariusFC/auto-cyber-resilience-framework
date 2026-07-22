# Raport de audit v1 — Aumovio Cyber Resilience Framework (POC academic)

- **Auditor:** Claude Opus (rol Audit / Arhitect Șef)
- **Data:** 2026-07-21
- **Obiect auditat:** `app_automotive.py` (410 linii) + `modules/{r155,fair,nis2,assets,scenarios,reports,__init__}.py`, produse de agentul Working (JOB 2)
- **Verdict global:** **CONFORM** (după remediere)

> Notă: raport de audit intern pentru un proiect de disertație. Datele din aplicație sunt ilustrative; acest document evaluează codul și conformitatea, nu constituie o evaluare oficială de conformitate.

## 1. Metodă

Audit pe două niveluri: (a) citire integrală a codului; (b) verificări deterministe rulate independent de auditor (nu opinii LLM):

| Verificare | Rezultat |
|---|---|
| `py_compile` toate fișierele | OK — fără erori de sintaxă |
| Căutare conexiuni externe / rețea (grep) | Zero (doar streamlit, pandas, plotly, numpy, stdlib) |
| Convergență medie Monte Carlo vs. ALE analitic (E[LEF]·E[LM]), 3 scenarii | Diferență < 0.2% → formulă corectă |
| ALE ≥ 0 și LEF ≥ 0 pe 200.000 iterații | Fără valori negative |

## 2. Conformitate — reguli de curs (ULBS)

- **AI = asistent, nu autor:** OK — fiecare modul declară explicit natura ilustrativă în docstring.
- **Fără date reale de producție:** OK — `DISCLAIMER_BANNER` pe toate tab-urile; active marcate „(ilustrativ)".
- **Fără KPI fabricate/hardcodate:** OK — toate cifrele sunt calculate (assets din DataFrame, NIS2 din auto-evaluare, ALE din Monte Carlo). Confirmat prin citirea codului. Corectează direct problema scriptului respins în sesiunea 3.

## 3. Conformitate — standarde

- **Open FAIR** (`modules/fair.py`): lanț canonic `LEF=TEF·Vuln`, `LM=PL+Bernoulli(SLEF)·SL`, `Risc=LEF·LM`. Pierderea secundară prin draw Bernoulli per-eveniment = semantică FAIR corectă. PERT-Beta cu λ=4 standard, edge-case `max==min` tratat. Seed reproductibil.
- **UN R155 Annex 5** (`modules/r155.py`): exact 7 categorii C1–C7, fidele taxonomiei Annex 5 Part A.
- **NIS2 / OUG 155-2024** (`modules/nis2.py`): profil entitate esențială; termene 24h / 72h / 1 lună conforme Art. 23; măsuri Art. 21 prezente; trasabilitate NIS2↔R155 implementată.
- **Izolare:** POC fără conexiuni reale — confirmat prin grep.

## 4. Observații și remediere

Cele 6 observații ridicate la audit au fost dispecerizate agentului Working și remediate; re-auditul (verificare independentă) le confirmă închise:

| # | Observație | Remediere | Status |
|---|---|---|---|
| 1 | Lipsă teste unitare | `TESTS/test_{fair,nis2,assets}.py` — 22 teste, convergență MC/analitic, reproductibilitate, edge-cases | Închis |
| 2 | Lipsă `requirements.txt` | Versiuni fixate | Închis |
| 3 | Notă metodologică ALE lipsă | Adăugată în `fair.py` docstring + UI (ALE = pierdere anuală *așteptată*; distribuție ≠ pierderi realizate pt. LEF<1) | Închis |
| 4 | Import mort `plotly.graph_objects as go` | Eliminat | Închis |
| 5 | Typo `perdere_primara` | Corectat peste tot | Închis |
| 6 | `validate_inventory` fără verificare NaN/gol | Extins pentru `nume`/`tip`, semnătură păstrată | Închis |

Re-audit: `py_compile` OK, `pytest` 22 passed, zero rețea introdusă, logica FAIR neatinsă.

## 5. Note reziduale (igienă) — închise prin refactoring

| # | Notă reziduală | Verificare finală | Status |
|---|---|---|---|
| 1 | `__pycache__/` urmărit accidental la JOB 2 | `.gitignore` acoperă cache-urile Python și `git ls-files -ci --exclude-standard` nu mai raportează fișiere | Închis |
| 2 | Compatibilitate `pandas==3.0.3` + `numpy==1.26.4` | Metadatele `pandas` cer `numpy>=1.26.0` pe Python 3.12; rezolvarea offline a `requirements.txt` și importurile tuturor pachetelor au trecut | Închis |

Hardening suplimentar: `.gitignore` exclude mediile virtuale, fișierele `.env`, logurile locale și cache-urile instrumentelor Python. Directorul `_data/` a fost pregătit pentru viitoarele feed-uri OSINT.

Verificare finală Refactoring: `compileall` pe `app_automotive.py` și `modules/` — OK; `pytest` — 22 teste trecute.

## 6. Concluzie

Bucla Audit → Working/Refactor → Verificare este închisă. Codul este conform cu nucleul de standarde (R155 + NIS2 + Open FAIR), respectă regulile de curs (fără fabricare, fără date reale, izolare) și este acoperit de teste unitare care validează corectitudinea formulelor deterministe.

## 7. Audit v2 — extensie mapare ATT&CK/CAPEC (`modules/attack_mapping.py`)

Cerere utilizator: verificare pe surse științifice verificate a oportunității de a include MITRE ATT&CK pentru contextul auto. Rezultat audit (documentat pe surse):
- MITRE ATT&CK "core" NU are matrice automotive dedicată → pentru auto se folosesc **Auto-ISAC Automotive Threat Matrix (ATM)** (analog ATT&CK, 13 tactici/~80 tehnici, bazat pe atacuri reale validate + cercetare peer-reviewed) și **ATT&CK for ICS** (pentru OT/producție).
- Ruta peer-reviewed pentru R155 este **CAPEC + CWE** (ACM Transactions on Privacy and Security 2024, DOI 10.1145/3644075 — mapare R155 ↔ CAPEC ↔ CWE). Articolul ACM: acces full-text eșuat (HTTP 403 paywall) → citat doar la nivel de abstract, de reconfirmat din bibliotecă înainte de citare finală.

Livrabil (Working) + reaudit independent (Opus):

| Criteriu | Rezultat |
|---|---|
| Acoperire R155-C1..C7 | MATCH exact, zero orfane |
| Zero-rețea | Confirmat (grep negativ) |
| Bloc SURSE + DISCLAIMER de rigoare | Prezente; disclaimer declară explicit natura ilustrativă și necesitatea verificării ID-urilor față de sursele oficiale |
| ATT&CK for ICS doar unde e OT | Doar C1 (ransomware) + C6 (manipulare control); rest `-` |
| Acuratețe ID-uri CAPEC/CWE/ICS | Perechi ID↔nume validate reale (ex. CAPEC-94 AiTM, CWE-320 Key Management Errors, T0828/T0831); zero fabricație |
| Teste | 41 passed (22 + 5 attack_mapping + 14 OSINT) |
| Tab Streamlit "Mapare ATT&CK/CAPEC" | Adăugat, reindexare taburi corectă (10/10) |

**Surse verificate:** blockharbor.io/blog/an-introduction-into-the-automotive-threat-matrix; ACM DOI 10.1145/3644075; ITU/GM Mackay "When 21434 and R155 ATT&CK"; Auto-ISAC ATM update (GM/Leboeuf); arXiv 2502.10825.

**Verdict audit v2: CONFORM.** Rezervă unică (auto-declarată în modul): ID-urile sunt exemple reprezentative, de reconfirmat față de capec.mitre.org / cwe.mitre.org / attack.mitre.org înainte de citarea finală în teză.
