# Audit v2 — Modul OSINT extins (MITRE ATT&CK / ATLAS)

**Proiect:** Aumovio Cyber Resilience Framework (POC academic, disertatie Securitate Cibernetica, ULBS)
**Agent:** AUDIT (independent)
**Data:** 2026-07-22
**Auditor:** Claude Opus 4.8, rol Audit (separat de agentul Working)
**Obiect auditat:** JOB 3 extins — `modules/osint.py` (436 linii), `_data/osint_feed.json` (11 inregistrari), `TESTS/test_osint.py` (27 teste), tab-ul "OSINT & Vulnerabilitati" din `app_automotive.py`. Neregresie colaterala: `modules/attack_mapping.py`.

> Regula de aur aplicata: toate constatarile provin din reverificare independenta (comenzi efectiv rulate + citire directa a codului), NU din reformularea raportului lui Working.

## Re-audit semantic dupa remediere — 2026-07-22

Aceasta sectiune **suprascrie verdictul semantic** al raportului istoric de mai
jos. Auditul initial valida compilarea si forma datelor, dar nu impunea prin cod
relatiile CAPEC-CWE, vocabularul ATM ori allowlist-ul MITRE.

### A. Compilare

```text
python -m compileall -q app_automotive.py modules TESTS
rezultat: PASS
```

### B. Teste structurale si de regresie

```text
python -m pytest -q
rezultat: 86 passed in 0.42s
```

Suita acopera explicit `T9999`, un ID ATLAS inexistent, tactici ATM nepermise,
statut semantic invalid, relatii CAPEC-CWE acceptate/respinse si regresiile C2/C6.

### C. Audit semantic executabil

- `modules/attack_mapping.py` expune `validate_attack_mappings()` si un
  allowlist inchis `RELATII_CAPEC_CWE_VERIFICATE`.
- Relatiile `VERIFIED` trebuie sa existe in allowlist si sa indice o pagina
  oficiala CAPEC; `UNVERIFIED` nu poate publica un CWE.
- CAPEC-98/CWE-200 a devenit CAPEC-98/CWE-451.
- CAPEC-390/CWE-306 a fost eliminat. CAPEC-390 ramane fara CWE, cu statut
  `UNVERIFIED`, deoarece CAPEC declara ca nu exista mapare intre corpusuri.
- CAPEC-97/CWE-320 a devenit CAPEC-97/CWE-327.
- `Manipulation` a fost eliminat. C2 foloseste `Manipulate Environment`, iar
  C6 `Affect Vehicle Function`; validatorul impune vocabularul ATM inchis.
- `technique_id` trece obligatoriu prin `MITRE_TECHNIQUES_VERIFICATE` dupa
  regex. `T9999` este respins.
- Prompt injection direct foloseste `AML.T0051.000`, indirect foloseste
  `AML.T0051.001`, iar tactica ambelor este `Execution (ATLAS)`.

### D. Verificare cu surse oficiale

| Element | Rezultat | Sursa primara |
|---|---|---|
| CAPEC-98 ↔ CWE-451 | VERIFIED | https://capec.mitre.org/data/definitions/98.html |
| CAPEC-390 ↔ CWE | nicio relatie publicata; CWE eliminat | https://capec.mitre.org/data/definitions/390.html |
| CAPEC-97 ↔ CWE-327 | VERIFIED | https://capec.mitre.org/data/definitions/97.html |
| ATM `Manipulate Environment` | vocabular oficial | https://atm.automotiveisac.com/technique/ATM-TA0001/ATM-T0003 |
| ATLAS `AML.T0051.000` Direct / `.001` Indirect | VERIFIED | https://github.com/mitre-atlas/atlas-data/blob/main/dist/ATLAS.yaml |

### E. Rezultate inca neconfirmate

- CAPEC-390 nu are o relatie CWE de confirmat: absenta este rezultatul oficial,
  iar tabelul nu mai pretinde CWE-306. `UNVERIFIED` indica lipsa perechii.
- Full-text-ul ACM TOPS, DOI `10.1145/3644075`, nu a fost consultat. Tabelul
  ramane ilustrativ si nu este prezentat ca reproducere a articolului.
- Alegerea tacticii ATM pentru R155 este o corelare analitica; validatorul
  confirma vocabularul, nu sustine ca Auto-ISAC publica maparea R155.

### F. Criteriu de inchidere

| Criteriu | Stare |
|---|---|
| Build trece | CONFORM |
| Toate testele trec | CONFORM — 86/86 |
| Relatiile CAPEC-CWE publicate sunt verificate | CONFORM; asocierea falsa C5 eliminata |
| Vocabular ATM restrictionat | CONFORM |
| Tehnici MITRE validate prin allowlist | CONFORM |
| Surse si limite semantice documentate | CONFORM |

**Verdict re-audit:** `CLOSED — semantic remediation verified`. Bucla
Audit → Working/Refactor → Verificare este inchisa pentru modificarile de cod.

---

## 1. Metoda (verificari independente rulate)

Am rulat urmatoarele comenzi in directorul proiectului si am citit integral `modules/osint.py`, `_data/osint_feed.json`, extrasul relevant din `app_automotive.py`, `modules/attack_mapping.py` si `runbook.md`.

### 1.1 Compilare
```
python3 -m py_compile app_automotive.py modules/*.py TESTS/*.py
-> COMPILE_OK (fara erori)
```

### 1.2 Suita de teste
```
python3 -m pytest TESTS/ -q
-> ............................................................  [100%]
   60 passed in 0.38s
```
`TESTS/test_osint.py` contine 27 functii `def test_` (numarate independent cu `grep -c`).

### 1.3 Invariant zero-retea
```
grep -rnE "requests|urllib|socket|http|urlopen|api_key|httpx" modules/osint.py
-> unica potrivire = linia 14, text de DOCSTRING:
   "Nu se face niciun apel de retea real (fara requests/urllib/socket)."
```
Importurile reale ale modulului (`grep -nE "^import |^from "`): `json, os, re, typing.List, pandas, modules.r155.R155_CATEGORIES`. Nicio biblioteca de retea. Invariantul "zero retea" (validat la audit v1) se mentine.

### 1.4 Eliminarea fallback-ului fortat R155-C7
```
grep -rn "CATEGORIE_FALLBACK|fallback|UNMAPPED|R155-C7" modules/osint.py
```
- Nu exista nicio constanta `CATEGORIE_FALLBACK` activa; termenul apare doar in comentarii care documenteaza ca a fost ELIMINATA.
- `SENTINELA_NEMAPAT = "UNMAPPED"` (linia 89).
- `map_threat_category_to_r155` (liniile 94-104): `.get(threat_category, SENTINELA_NEMAPAT)` — categorie necunoscuta -> literal `"UNMAPPED"`, NU R155-C7. Exista `assert` care garanteaza ca rezultatul e ori `"UNMAPPED"`, ori un ID R155 valid.
- `R155-C7` apare ca mapare DOAR pentru `"Insufficient Security Controls"` (linia 84).

Verificare comportamentala (rulare directa a functiei):
```
map('AI Agent Over-Privileged Access')  -> UNMAPPED
map('CevaCategorieInexistenta')         -> UNMAPPED
map('Insufficient Security Controls')   -> R155-C7
```

### 1.5 Continutul `_data/osint_feed.json`
Rulare `json.load` + inspectie:
- **11 inregistrari** (CVE-2026-AUMO-001 ... -011).
- Toate 11 contin cele 5 campuri noi (`technique_id, tactic, attack_domain, mitigations, confidence`) — zero campuri noi lipsa.
- Sursa unica distincta: `"Date sintetice POC (nu feed real)"`.
- `grep "CSI_Linux_Intelligence|OSINT_NVD_Feed"` in JSON si in `osint.py` -> exit 1 (ZERO potriviri). Etichetele inselatoare sunt absente din date si din cod.
- CVE-urile sunt fictive, de forma `CVE-2026-AUMO-XXX`, documentate explicit ca demonstrative.

### 1.6 technique_id distincte vs. set confirmat
```
technique_id distincte extrase din JSON:
['AML.T0051', 'AML.T0051.001', 'T1078', 'T1133', 'T1190', 'T1195', 'T1486', 'T1490', 'T1530']
Set confirmat (primar, attack.mitre.org): T1190, T1195, T1133, T1078, T1486, T1490, T1530
Set confirmat (secundar): AML.T0051, AML.T0051.001
ID-uri in afara setului confirmat: NICIUNA
CVE-2026-AUMO-003 (CAN Gateway) technique_id: None  (corect — nu s-a fortat un ID)
```

### 1.7 Logica de validare (rulare directa a functiilor)
```
validate_osint_feed_rules(df valid)   -> []  (fara erori)
cvss_score=11.5                       -> "cvss_score in afara intervalului [0.0, 10.0] pentru 'CVE-2026-AUMO-001': 11.5"
duplicat CVE-2026-AUMO-001            -> "ID-uri cve_id duplicate detectate in feed: ['CVE-2026-AUMO-001']"
technique_id='X9999'                  -> "technique_id cu format invalid ... (asteptat T#### / T####.### sau AML.T#### / AML.T####.###)"
```
Regex-uri (liniile 67-68): `^T[0-9]{4}(\.[0-9]{3})?$` (ATT&CK) si `^AML\.T[0-9]{4}(\.[0-9]{3})?$` (ATLAS). Ambele sunt efectiv folosite in `_valideaza_format_technique_id`; `None`/`NaN` sunt corect ignorate.

### 1.8 Coexistenta cu `modules/attack_mapping.py`
```
python3 -c "import modules.attack_mapping, modules.osint"  -> ambele importate OK
```
`attack_mapping.py` expune `ATTACK_MAPPINGS`, `AttackMapping`, `NU_SE_APLICA`, `as_table_rows`, `get_mapping_by_id` — nume disjuncte de cele din `osint.py`. Fara conflict de import sau namespace. `py_compile` si pytest (care importa ambele) trec.

---

## 2. Tabel de constatari per criteriu

| # | Criteriu | Verdict | Dovada |
|---|----------|---------|--------|
| 1 | `py_compile` pe app + module + teste | **CONFORM** | COMPILE_OK, fara erori |
| 2 | `pytest TESTS/` trece | **CONFORM** | 60 passed in 0.38s (27 teste in test_osint.py) |
| 3 | Invariant zero-retea in `osint.py` | **CONFORM** | unica potrivire grep = docstring; importuri fara biblioteci de retea |
| 4 | Eliminare fallback fortat R155-C7 | **CONFORM** | `UNMAPPED` returnat pentru categorii necunoscute; R155-C7 doar mapare explicita |
| 5 | 11 inregistrari, campuri noi complete | **CONFORM** | 11 rows, 0 campuri noi lipsa |
| 6 | Sursa NU foloseste etichete inselatoare | **CONFORM** | sursa unica "Date sintetice POC (nu feed real)"; 0 potriviri CSI_Linux/NVD |
| 7 | technique_id in setul confirmat | **CONFORM** | 9 ID-uri distincte, toate in set; 0 abateri |
| 8 | CVE-003 (CAN Gateway) technique_id null | **CONFORM** | `None` documentat cu justificare (ATT&CK nu acopera nivelul OT/CAN) |
| 9 | Validare CVSS [0,10] | **CONFORM** | detecteaza 11.5 in afara intervalului |
| 10 | Detectare cve_id duplicat | **CONFORM** | detecteaza duplicat injectat |
| 11 | Regex format technique_id (ATT&CK/ATLAS) | **CONFORM** | respinge 'X9999'; accepta T####/AML.T#### |
| 12 | Coexistenta cu attack_mapping.py | **CONFORM** | import comun OK, namespace disjunct, pytest verde |

**Abateri blocante identificate: NICIUNA.** Toate cele 12 criterii verificate independent au iesit CONFORM.

---

## 3. Observatii informative (severitate scazuta, neblocante)

Audit NU remediaza; documentate pentru eventuala corectie de catre Working / nota a Orchestrator-ului.

| # | Observatie | Referinta | Recomandare |
|---|-----------|-----------|-------------|
| 1 | CVE-2026-AUMO-010 descrie prompt injection **DIRECT** dar foloseste ID-ul **parinte** `AML.T0051`, in timp ce inregistrarea 011 (Indirect) foloseste subtehnica `AML.T0051.001`. NU este fabricatie — `AML.T0051` este in setul confirmat si regexul accepta si formatul de subtehnica. Pentru rigoare de teza, directul ar fi mai precis pe o subtehnica dedicata Direct, simetric cu `.001`. **Atentie:** un eventual ID de subtehnica pentru "Direct" NU se afla in setul meu confirmat (T0051 + T0051.001) — daca se adopta, trebuie reconfirmat separat din sursa primara inainte de citare. | `modules/osint.py` rec. 010 (~linia 286) + `_data/osint_feed.json` rec. 010 | Optional: mapare mai fina a directului pe subtehnica dedicata (dupa reconfirmare) SAU pastrarea parintelui cu justificare documentata. |
| 2 | `runbook.md:22` (Sesiunea 7) pastreaza afirmatia istorica "Categorii necunoscute cad explicit pe `R155-C7` (fallback vizibil)" — descrie starea VECHE, contrazisa corect de codul curent (`UNMAPPED`). Nu este abatere de cod, ci remanenta narativa in log. Nu am modificat `runbook.md` (in afara scope-ului meu de scriere). | `runbook.md:22` | Orchestrator poate adauga o nota de superseding; codul curent e corect. |

---

## 4. Verdict global

**CONFORM (fara abateri blocante; 2 observatii informative, severitate scazuta).** Livrabilul lui Working corespunde integral pretentiilor, verificat independent prin rulare de comenzi si citire de cod. Codul respecta regulile de onestitate ale proiectului: fara feed de retea real, fara etichete de sursa inselatoare, fara ID-uri MITRE inventate, fara maparea falsa fortata pe R155-C7. Cele doua observatii nu blocheaza considerarea JOB 3 extins ca fiind conform si utilizabil pentru teza/prezentare.

---

## 5. Rezerve proeminente (obligatoriu de consemnat pentru teza)

1. **ATLAS AML.T0051 / AML.T0051.001** — verificate DOAR din surse secundare convergente. `atlas.mitre.org` nu randeaza la fetch simplu (site JS-rendered), deci auditul NU a putut face un control direct pe sursa primara. **Rezerva de citare:** ambele ID-uri trebuie reconfirmate din `atlas.mitre.org` (UI oficial) inainte de citarea finala in lucrare.
2. **Full-text ACM TOPS DOI 10.1145/3644075** — ramane inaccesibil (HTTP 403) conform audit v1/v2 anterior; nu a putut fi consultat integral. De reconfirmat accesul institutional ULBS inainte de citare.
3. **Toate ID-urile tehnice** (inclusiv cele 7 ATT&CK Enterprise marcate ca sursa primara) trebuie recontrolate manual fata de sursele oficiale MITRE inainte de citarea finala. Auditul confirma DOAR ca setul din date coincide cu setul declarat verificat, nu re-executa verificarea externa a fiecarui ID pe attack.mitre.org.

---

## 6. Puncte forte de onestitate (de consemnat pozitiv)

- **Eliminarea fallback-ului fals:** categoriile nemapate primesc sentinela literala `"UNMAPPED"` in loc de a fi impinse artificial pe R155-C7 — se evita o trasabilitate falsa. Confirmat comportamental (`AI Agent Over-Privileged Access` -> `UNMAPPED`).
- **`technique_id: null` la CVE-2026-AUMO-003 (CAN Gateway):** nu s-a inventat un ID MITRE nepotrivit pentru un nivel (magistrala CAN / OT-vehicul) pe care ATT&CK Enterprise nu il acopera. Decizie documentata in comentariu.
- **Relabelarea surselor sintetice:** toate inregistrarile poarta `"Date sintetice POC (nu feed real)"`; disclaimerul de modul (liniile 1-30) declara explicit natura fictiva a CVE-urilor si a campului `confidence` (eticheta calitativa manuala, nu scor calculat).
- **Validare defensiva reala:** interval CVSS, duplicate cve_id si regex technique_id sunt implementate si demonstrabil functionale, nu doar declarate.

---

*Audit realizat fara commit git, fara pornirea Streamlit si fara modificarea vreunui fisier in afara acestui raport (`_projects/proof/audit_v2.md`).*
