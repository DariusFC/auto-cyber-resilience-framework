# Raport de audit v2 — Aumovio Cyber Resilience Framework (POC academic)

- **Auditor:** Claude Opus 4.8 (rol Audit — agent independent, separat de Working)
- **Data:** 2026-07-22
- **Obiect auditat:** JOB 3 extins — `modules/osint.py` (436 linii), `_data/osint_feed.json` (11 înregistrări), `TESTS/test_osint.py` (teste OSINT), tab-ul "OSINT & Vulnerabilitati" din `app_automotive.py`. Verificare colaterală de neregresie: `modules/attack_mapping.py` + `TESTS/test_attack_mapping.py`.
- **Verdict global:** **CONFORM** (2 observații informative, severitate scăzută, niciuna blocantă)

> Notă: raport de audit intern pentru un proiect de disertație. Datele din aplicație sunt ilustrative/sintetice; acest document evaluează codul și conformitatea, nu constituie o evaluare oficială de securitate. Independent de raportul agentului Working — toate verificările au fost rulate determinist de auditor, nu preluate din declarații.

## 1. Metodă

Audit pe două niveluri: (a) citire integrală a codului auditat; (b) verificări deterministe rulate independent (comenzi efectiv executate, nu opinii LLM), plus o verificare externă independentă (WebFetch/WebSearch) pentru un identificator MITRE ATLAS.

## 2. Tabel de verificări deterministe

| # | Verificare | Comandă / metodă | Rezultat |
|---|---|---|---|
| 1 | Sintaxă | `py_compile app_automotive.py modules/*.py` | **OK** — zero erori |
| 2 | Teste | `pytest TESTS/ -q` | **60 passed** / 0 failed |
| 3 | Zero rețea reală în `osint.py` | grep `requests\|urllib\|socket\|http.client\|httpx\|urlopen\|aiohttp` | Zero apeluri reale. Singurele potriviri: cuvântul "socket/urllib" în docstring (linia 14) și `dict.get()` (linia 102) — nu sunt I/O de rețea. Confirmat izolat. |
| 4 | Onestitate etichetare sursă (JSON) | grep `CSI_Linux_Intelligence\|OSINT_NVD_Feed` în feed + cod | Absente din `_data/osint_feed.json` și `modules/osint.py`. Toate cele 11 înregistrări au `source = "Date sintetice POC (nu feed real)"`. Etichetele interzise apar DOAR în testul negativ `test_osint.py:54` care verifică absența lor. |
| 5 | Fallback R155-C7 eliminat (rulat, nu doar citit) | `python3 -c "from modules.osint import map_threat_category_to_r155; print(map_threat_category_to_r155('ceva inexistent absurd 12345'))"` | Returnează **`'UNMAPPED'`** (sentinela `SENTINELA_NEMAPAT`), NU `R155-C7`. Confirmat că `CATEGORIE_FALLBACK` nu mai există în cod; `R155-C7` apare doar ca mapare EXPLICITĂ ("Insufficient Security Controls", linia 84) + docstrings. |
| 6 | ID-uri MITRE — doar cele 9 verificate + null | Extras `technique_id` unic din feed via Python | Valori: `T1078, T1133, T1190, T1195, T1486, T1490, T1530, AML.T0051, AML.T0051.001, None`. Mulțimea `ids − (allowed ∪ {null}) = ∅`. Zero ID-uri în afara listei. |
| 7a | CVSS în afara [0,10] respins | ad-hoc `validate_osint_feed_rules` cu 11.0 și -2.0 | Ambele generează eroare (True). |
| 7b | `cve_id` duplicat detectat | ad-hoc cu `['X','X']` | Eroare: `"ID-uri cve_id duplicate detectate in feed: ['X']"` |
| 7c | `technique_id` format greșit respins | ad-hoc cu `'XYZ123'` | Eroare de format (regex ATT&CK/ATLAS respinge). |
| 8 | Neregresie `attack_mapping.py` | `py_compile` + `pytest TESTS/test_attack_mapping.py` | Fișier prezent, compilează OK, **5 passed**. Neafectat de JOB 3 extins (fișiere separate, fără conflict de import). |
| 9 | Cablare tab-uri Streamlit | citire `app_automotive.py:458-491` | 10 tab-uri declarate, toate cablate `tabs[0..9]`; `render_osint_tab` → `tabs[9]`. Import `osint` prezent (linia 19). |
| 10 | Fabricare KPI / cifre hardcodate | grep `acuratete\|accuracy\|precizie\|%\|f1\|recall` în `osint.py` + tab | Zero. `confidence` este etichetă calitativă manuală (Ridicat/Mediu/Scazut), declarată explicit ca NON-calculată în docstring (liniile 27-29). Singurul procent din UI (NIS2 `procent_acoperire`) este calculat cu formulă afișată — în afara obiectului acestui audit, dar verificat că nu e hardcodat. |

## 3. Verificare externă independentă — MITRE ATLAS AML.T0051

Sarcină: confirmare independentă a `AML.T0051` (Orchestrator o avea doar din surse secundare).

- `WebFetch` direct pe `https://atlas.mitre.org/techniques/AML.T0051` → **HTTP 404** (site JS-rendered; reproduce exact limitarea raportată de Orchestrator — atlas.mitre.org nu răspunde la fetch simplu).
- `WebSearch` — surse terțe credibile convergente confirmă:
  - **AML.T0051 = "LLM Prompt Injection"**, tactică **Initial Access** — confirmat.
  - **AML.T0051.001 = "Indirect"** (prompt injection indirect) — confirmat, corespunde exact utilizării din înregistrarea CVE-2026-AUMO-011 (prompt injection INDIRECT).
  - Sub-tehnica **Direct** este catalogată de ATLAS ca **AML.T0051.000**.

**Concluzie verificare externă:** AML.T0051 și AML.T0051.001 sunt identificatori MITRE ATLAS REALI, cu nume/tactică corecte. Reușit — nu mai depinde exclusiv de sursele secundare ale Orchestrator-ului. Rămâne recomandarea de control final pe atlas.mitre.org (UI JS) înainte de citarea în teză.

## 4. Observații (severitate)

Niciuna blocantă. Documentate pentru eventuală remediere de către Working (Audit NU remediază).

| # | Observație | Fișier / referință | Severitate | Recomandare |
|---|---|---|---|---|
| 1 | Înregistrarea CVE-2026-AUMO-010 descrie prompt injection **DIRECT** dar folosește ID-ul PĂRINTE `AML.T0051`, în timp ce ATLAS are o sub-tehnică dedicată `AML.T0051.000` (Direct). Nu este fabricație (ID-ul părinte e real și valid), dar pentru rigoare de teză directul ar fi mai precis mapat pe `.000`, simetric cu `.001` (Indirect) deja folosit la înregistrarea 011. | `modules/osint.py` (rec. 010, linia ~286) + `_data/osint_feed.json` (rec. 010) | Scăzută (informativă) | Opțional: schimbă `AML.T0051` → `AML.T0051.000` la înregistrarea directă; sau lasă părintele și documentează alegerea. Notă: regexul de validare NU acceptă în prezent `.000`? — verificat: `^AML\.T[0-9]{4}(\.[0-9]{3})?$` acceptă `.000`, deci nu blochează. |
| 2 | `runbook.md` (Sesiunea 7, linia 22) mai afirmă istoric "Categorii necunoscute cad explicit pe `R155-C7` (fallback vizibil)" — descrie starea VECHE (JOB 3 inițial), acum contrazisă corect de codul curent (UNMAPPED). Nu e o abatere de cod, ci o rămășiță narativă în log. Nu am modificat runbook (interdicție explicită). | `runbook.md:22` | Scăzută (informativă) | Orchestrator poate adăuga o notă de superseding; codul curent e corect, nu necesită schimbare. |

## 5. Concluzie / Verdict final

**CONFORM.**

- Sintaxă OK, **60/60 teste trec**, zero rețea reală, etichetare de sursă onestă (sintetică, fără provenienți falși), fallback forțat R155-C7 **eliminat efectiv** (confirmat prin execuție, nu doar docstring), toți cei 9 `technique_id` + null se încadrează strict în lista verificată, validările CVSS/duplicate/format funcționează empiric, `attack_mapping.py` neregresat (5/5 teste), 10 tab-uri corect cablate, zero KPI fabricat.
- Verificarea externă independentă a confirmat suplimentar `AML.T0051` / `AML.T0051.001` din surse terțe credibile.
- Cele 2 observații sunt informative (severitate scăzută), niciuna nu blochează considerarea JOB 3 extins ca fiind conform.

Bucla Audit → (Working) rămâne deschisă doar pentru cele 2 observații opționale; livrabilul JOB 3 extins este conform și utilizabil pentru teză/prezentare, cu rezerva standard de reconfirmare finală a ID-urilor MITRE pe sursele oficiale înainte de citare.
