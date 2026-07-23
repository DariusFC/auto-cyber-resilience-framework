# RUNBOOK — Aumovio Cyber Resilience Framework

## Status curent
- Fază: separare JOB 8/JOB 9, threat modeling și audit de deploy, 2026-07-23.
- Aplicație canonică: `app_automotive.py` (Streamlit).
- JOB 8: `modules/incident_sim.py` + `modules/uat.py`; teste dedicate
  `TESTS/test_incident_sim.py` + `TESTS/test_uat.py`.
- JOB 9: `modules/export_job9.py` + `modules/export_report.py`; teste dedicate
  `TESTS/test_export_job9.py` + `TESTS/test_export_report.py`.
- `modules/roadmap.py` este supliment strategic și nu mai conține export JOB 9.
- Threat model: `modules/threat_model.py`, cu SQL injection, prompt injection
  direct/indirect, lanț compus SQL→RAG/agent și risc post-quantum separate
  semantic; mapările fără corespondent R155 rămân `UNMAPPED`.
- Ultima verificare locală: compile PASS, **246/246 teste PASS** cu warnings
  Python tratate ca erori; server Streamlit pornit real, HTTP 200 și health
  `ok`.
- Verdict deploy: tehnic pregătit pentru POC controlat; release-ul rămâne
  blocat până la versionarea și publicarea snapshotului dirty/untracked.
- Rapoarte curente: `_projects/proof/audit_job8.md`,
  `_projects/proof/audit_job9.md`,
  `_projects/proof/audit_deploy_readiness.md`.
- `_projects/proof/audit_jobs_1_9.md` rămâne dovadă istorică a snapshotului
  din 2026-07-22 și este supersedat pentru JOB 8/9 de rapoartele de mai sus.

## Referinta audit transversal (sesiunea 15 — rezolvat)
- Observatia intermediara ca `_projects/proof/audit_jobs_1_9.md` lipsea a fost
  valida pentru snapshot-ul inspectat atunci. Raportul exista acum, contine
  dovezile reproductibile si rezolva referinta din `CLAUDE.md`/`help.md`.
- Creat `TOOLS/README.md` (la cererea utilizatorului): documentează stack-ul de unelte/agenți AI folosite (confirmat vs. raportat de utilizator) și sursele/referințele externe verificate pe parcursul JOB 1-9.

## Audit v1 (Opus) — JOB 2
- Raport complet: `_projects/proof/audit_v1.md`.
- Verdict: **CONFORM**. Formule Open FAIR corecte (convergență Monte Carlo vs. analitic < 0.2%), R155 = 7 categorii fidele Annex 5, NIS2 = termene 24h/72h/1lună + profil entitate esențială, zero conexiuni de rețea, zero KPI fabricate.
- 6 observații ridicate → dispecerizate agentului Working → remediate → re-auditate (toate închise): teste unitare, requirements.txt, notă metodologică ALE, import mort `go`, typo `perdere_primara`, robustețe `validate_inventory`.
- 2 note reziduale de igienă → dispecerizate la Working → **remediate și re-auditate (închise)**: `.gitignore` creat + `__pycache__` scos din index (8 `.pyc`, surse intacte); compatibilitate `pandas==3.0.3`/`numpy==1.26.4` confirmată funcțională în mediu. Regresie: 22 teste trec.
- **JOB 2 + audit: COMPLET.** Rest git de comis (la decizia utilizatorului): surse `.py`, `TESTS/`, `.gitignore`, `requirements.txt`, `_projects/proof/audit_v1.md`, loguri. Niciun commit făcut încă.
- Notă (descoperit sesiunea 6): există deja 4 commit-uri git reale, sub identitatea utilizatorului (`DariusFC`), făcute în afara acestei sesiuni (probabil via Codex/manual). Director nou `_data/.gitkeep` apărut, netracked la momentul descoperirii.

## Sesiunea 7 — JOB 3: Ingestie OSINT & Vulnerability Parser
- Utilizator a furnizat un script Python (`ingest_osint_feed`) pentru ingestie de date OSINT/vulnerabilități, compatibil conceptual cu feed-uri CSI Linux/NVD, menit să pregătească date pentru maparea R155.
- **Observație Orchestrator (Nu minți/Nu inventa):** scriptul original eticheta date sintetice cu `source: "CSI_Linux_Intelligence"` / `"OSINT_NVD_Feed"`, sugerând proveniență reală. Corectat în delegarea către Working: sursă relabelată explicit ca "date sintetice POC", fără apel de rețea real (păstrează invariantul "zero rețea" validat la audit v1).
- Task delegat agentului Working: `modules/osint.py` (ingestie + validare + mapare `threat_category` → categorie R155), date în `_data/osint_feed.json`, teste în `TESTS/test_osint.py`, integrare opțională tab Streamlit "OSINT & Vulnerabilități".
- **Working finalizat:** `modules/osint.py` (ingestie, `validate_osint_structure`, `map_threat_category_to_r155`, `is_mapped_directly`, `with_r155_mapping`); `_data/osint_feed.json` (4 înregistrări seed, inclusiv CAN Gateway și OBD diagnostic port); `TESTS/test_osint.py` (14 teste); tab nou `"OSINT & Vulnerabilitati"` în `app_automotive.py`.
- **Verificare independentă Orchestrator (nu doar raportul Working):** `py_compile` OK; `pytest TESTS/` → **36/36 teste trec**; `_data/osint_feed.json` conține exclusiv `source: "Date sintetice POC (nu feed real)"` — zero urmă din etichetele originale înșelătoare (`CSI_Linux_Intelligence`/`OSINT_NVD_Feed`) în date sau cod (singura apariție e în testul negativ care verifică absența lor); zero apeluri de rețea reale în `modules/osint.py` (grep negativ pe requests/urllib/socket).
- Categorii necunoscute: comportament INIȚIAL era fallback pe `R155-C7`; **SUPERSEDAT în sesiunea 8** (vezi mai jos) — acum primesc sentinela literală `UNMAPPED`, afișată distinct în UI (nu forțate pe R155-C7). Corectat post-audit v2 (obs. informativă).
- **JOB 3: FINALIZAT și verificat.**

## Sesiunea 8 — Audit v2: mapare ATT&CK/CAPEC (pe surse științifice)
- Cerere utilizator: verificare pe surse verificate/peer-reviewed dacă merită includerea MITRE ATT&CK pentru contextul auto Aumovio. Audit realizat cu WebSearch/WebFetch.
- **Constatare documentată:** ATT&CK core NU are matrice automotive → se folosesc **Auto-ISAC ATM** (analog ATT&CK, bazat pe atacuri reale validate + peer-review) + **ATT&CK for ICS** (OT). Ruta peer-reviewed pentru R155 = **CAPEC/CWE** (ACM TOPS 2024, DOI 10.1145/3644075). Articolul ACM: full-text inaccesibil (HTTP 403), citat doar abstract — de reconfirmat.
- Delegat Working → `modules/attack_mapping.py` (tabel static R155-C1..C7 ↔ CAPEC/CWE/ATM/ATT&CK-ICS), `TESTS/test_attack_mapping.py` (5 teste), tab Streamlit "Mapare ATT&CK/CAPEC".
- **Reaudit independent (Opus): CONFORM.** Acoperire R155 MATCH exact (zero orfane), zero-rețea, bloc SURSE + DISCLAIMER prezente, ID-uri CAPEC/CWE/ICS validate reale (fără fabricație), ATT&CK-ICS doar unde e OT (C1/C6), **41 teste trec**, taburi reindexate corect (10/10).
- Raport detaliat: `_projects/proof/audit_v1.md`, secțiunea 7. Rezervă unică: ID-urile = exemple reprezentative, de reconfirmat față de sursele oficiale MITRE înainte de citarea în teză.

## Sesiunea 8 — JOB 3 extins: îmbogățire MITRE ATT&CK/ATLAS + eliminare mapare forțată R155-C7
- Utilizator a cerut (posibil pe baza unui audit extern): câmpuri noi (`technique_id`, `tactic`, `attack_domain`, `mitigations`, `confidence`), eliminarea fallback-ului forțat pe R155-C7 (marcare explicită `UNMAPPED`), validare extinsă (interval CVSS, duplicate `cve_id`, format valid tehnică MITRE), acoperire explicită pentru T1486/T1490 (ransomware), T1133/T1078 (VPN/MFA), T1530/T1190 (Databricks/Cloud), T1195 (supply chain/OTA), MITRE ATLAS pentru prompt injection/agenți MCP, plus `_projects/proof/audit_v2.md`.
- **Verificare Orchestrator ÎNAINTE de delegare (regula „Nu inventa" pentru identificatori tehnici reali):** verificate direct pe `attack.mitre.org` (WebFetch): T1486, T1490, T1133, T1078, T1530, T1190, T1195 — toate confirmate din sursă oficială (nume tehnică + tactică). Pentru MITRE ATLAS: `atlas.mitre.org` nu a răspuns la fetch direct (site JS-rendered, 404 pe WebFetch); confirmat totuși, prin mai multe surse secundare convergente (WebSearch), `AML.T0051` (LLM Prompt Injection) și subtehnica `AML.T0051.001` (Indirect) — marcat explicit ca "verificat din surse secundare, nu sursă primară" în datele generate.
- Task delegat agentului Working (vezi detalii în brief-ul dat): extindere `modules/osint.py` + `_data/osint_feed.json` + validare + teste; audit_v2.md va fi produs separat de un agent Audit independent (nu de Working), după finalizarea codului.
- **Working finalizat.** `_data/osint_feed.json` extins la 11 înregistrări (4 vechi îmbogățite + 7 noi), toate cu `technique_id/tactic/attack_domain/mitigations/confidence`. `THREAT_CATEGORY_TO_R155` devenit listă închisă (7 mapări explicite, inclusiv nouă intrare "Insufficient Security Controls"→R155-C7); orice altă categorie nepotrivită → sentinelă literală `"UNMAPPED"` (nu mai există fallback implicit `CATEGORIE_FALLBACK`, eliminat din cod). Validare extinsă: interval CVSS [0,10], detectare `cve_id` duplicat, regex format `technique_id` (ATT&CK `T\d{4}(\.\d{3})?` / ATLAS `AML\.T\d{4}(\.\d{3})?`). UI: tab OSINT afișează distinct rândurile UNMAPPED via `st.warning` + tabel dedicat.
- **Verificare independentă Orchestrator:** `py_compile` OK; `pytest TESTS/` → **60/60 teste trec**; toate cele 9 `technique_id` folosite (+1 `null` documentat pt. CVE-003, CAN Gateway — niciun ID verificat nu acoperă OT/CAN bus intern) se regăsesc exact în lista de 9 confirmate de Orchestrator (7 ATT&CK sursă primară + 2 ATLAS surse secundare); `"R155-C7"` apare în cod DOAR ca mapare explicită documentată; coexistă corect cu `modules/attack_mapping.py` (creat extern, sesiunea 8 anterioară) — fișiere separate, fără conflict; 10 tab-uri Streamlit, toate cablate.
- **JOB 3 extins: FINALIZAT și verificat.** Rămâne: `_projects/proof/audit_v2.md`, de produs printr-un agent Audit independent separat (nu Working) — următorul pas.
- Utilizator a ales explicit modelul pentru subagentul Audit: **Opus 4.8** (nu Sonnet 5, modelul sesiunii curente).
- **Audit v2 (Opus 4.8) finalizat. Verdict: CONFORM.** Raport: `_projects/proof/audit_v2.md`. Verificări determinist rulate de auditor (nu preluate din raportul Working): py_compile OK, pytest 60/60, zero rețea reală, sursă onest relabelată, fallback R155-C7 confirmat eliminat (rulat empiric `map_threat_category_to_r155('necunoscut')` → `'UNMAPPED'`), technique_id-uri toate în setul verificat, validare CVSS/duplicate/format confirmată empiric, `attack_mapping.py` neregresat (5/5 teste), zero KPI fabricat.
- **2 observații informative, severitate scăzută, niciuna blocantă:** (1) CVE-2026-AUMO-010 (prompt injection DIRECT) folosește ID-ul părinte `AML.T0051` în loc de subtehnica `.000` (Direct) — nu e fabricație, doar imprecizie minoră; (2) `runbook.md` (sesiunea 7) păstrează o mențiune istorică depășită despre fallback pe R155-C7 — remanență narativă în log, nu abatere de cod.
- **Verificare independentă Orchestrator (a treia oară, peste raportul Audit):** confirmat direct `audit_v2.md` există și conține tabelul de verificări; re-rulat `pytest TESTS/` → 60/60; re-rulat empiric `map_threat_category_to_r155('...')` → `'UNMAPPED'`; confirmat conținutul exact al CVE-010 (technique_id=`AML.T0051`, nu `.000`).
- **JOB 3 extins + audit v2: COMPLET.** Cele 2 observații informative rămân opționale (remediere la latitudinea utilizatorului, nu blochează nimic). Niciun commit făcut de această sesiune.

## 2026-07-22 — Remediere semantică JOB 4 (Refactoring Codex)
- Auditul extern citat de utilizator descria un snapshot anterior; starea a fost verificată din nou direct în workspace și în sursele primare.
- Corectat CAPEC-98/CWE-451 și CAPEC-97/CWE-327; eliminată asocierea falsă CAPEC-390/CWE-306, cu statut explicit `UNVERIFIED` și fără CWE publicat.
- Adăugat validator pentru relații CAPEC-CWE, statut, sursă oficială și vocabular ATM închis; `Manipulation` eliminat din C2/C6.
- Validatorul OSINT impune allowlist-ul MITRE; `T9999` este respins. Prompt injection direct folosește `AML.T0051.000`, confirmat în distribuția oficială machine-readable `mitre-atlas/atlas-data`; tactica ATLAS este `Execution`.
- Verificare: `compileall` PASS; `pytest` **86/86**. Detalii în `_projects/proof/audit_v2.md`.
- Status: **CLOSED — Audit → Working/Refactor → Verificare**.

## Sesiunea 9 — JOB 4: Mapare extinsă (ATT&CK Enterprise+ICS, EMB3D, ATLAS) + reparare semantică
- Utilizator a relatat constatări de la un "AI Audit Refactory" extern despre `modules/attack_mapping.py`: 3 perechi CAPEC↔CWE greșite, tactică ATM invalidă "Manipulation", teste care nu validează semantic, audit v2 care nu a re-auditat semantic attack_mapping.py, allowlist `MITRE_TECHNIQUES_VERIFICATE` neimpusă de validator, AML.T0051 vs .000 nerezolvat.
- **Verificare Orchestrator ÎNAINTE de delegare (surse oficiale, regula „Nu inventa"):**
  - CAPEC-98 (Phishing) → oficial **CWE-451**, NU CWE-200 (confirmat capec.mitre.org). Cod greșit confirmat.
  - CAPEC-390 (Bypassing Physical Security) → oficial **NU are nicio mapare CWE** (pagina CAPEC declară explicit lipsa mapării) — NU doar "nu CWE-306", ci zero mapare oficială. Cod greșit confirmat.
  - CAPEC-97 (Cryptanalysis) → oficial CWE-327/1204/1240/1241/1279, NU CWE-320. Cod greșit confirmat.
  - T0828, T0831 (ATT&CK for ICS, deja în cod) → confirmate corecte din sursă oficială, nu necesită corecție.
  - ATM tactic "Manipulation": confirmat că NU e denumire oficială; "Manipulate Environment" (ATM-TA0001) și "Affect Vehicle Function" sunt tactici ATM reale confirmate (site JS-rendered, listă completă neaccesibilă prin WebFetch — Working trebuie să încerce verificare suplimentară înainte de a alege).
  - `MITRE_TECHNIQUES_VERIFICATE` (în `modules/osint.py`) confirmat NEIMPUS de validator — doar regex, nu apartenență la listă. Gaură reală, nu falsă alarmă.
  - MITRE EMB3D confirmat real (threat model dispozitive embedded/auto), format ID `TID-###` (amenințări) / `MID-###` (atenuări).
- Task delegat agentului Working: fix CAPEC/CWE (3 perechi), fix tactică ATM (verificare suplimentară + alegere justificată), enforcement allowlist tehnici, fix AML.T0051→`.000` la CVE-010, cercetare+integrare EMB3D (cu verificare oficială înainte de folosire), extindere teste (`test_attack_mapping.py` + `test_osint.py`) pentru acoperire semantică, nu doar structurală.
- `_projects/proof/audit_v2.md` NU se modifică (istoric, corect la momentul lui). Va urma un `audit_v3.md` separat, prin agent Audit independent, după finalizarea Working.
- **Working finalizat.** `modules/attack_mapping.py`: CAPEC-98→CWE-451, CAPEC-390→`NU_SE_APLICA` (fără mapare CWE oficială, nu s-a inventat înlocuitor), CAPEC-97→CWE-327; `atm_tactic` "Manipulation" înlocuit cu "Manipulate Environment" (R155-C2) / "Affect Vehicle Function" (R155-C6), încredere Mediu (surse secundare convergente, lista oficială ATM nefetchabilă — site JS). `modules/osint.py`: allowlist `MITRE_TECHNIQUES_VERIFICATE` acum IMPUS efectiv de validator (nu doar regex); CVE-010 corectat la `AML.T0051.000` (Direct), CVE-011 rămâne `AML.T0051.001` (Indirect); câmp nou `embedded_technique_id` (EMB3D) cu allowlist proprie, 3 TID-uri folosite (TID-211 OTA, TID-407 CAN Gateway, TID-311 OBD), niciun TID inventat pentru IVS-Gateway-ECU (nu s-a găsit sursă verificabilă — lăsat gol, onest).
- **Verificare independentă Orchestrator:** `py_compile` OK; `pytest TESTS/` → **86/86 teste trec** (de la 65); `cwe=`/`atm_tactic=` verificate direct în cod — zero CWE-200/306/320 greșite, zero "Manipulation" rămas; allowlist verificat empiric (`T9999` respins cu mesaj clar); CVE-010/011 confirmate; **cele 3 TID-uri EMB3D verificate independent prin WebSearch** (titluri identice: TID-211 Unauthenticated Firmware Installation, TID-311 Default Credentials, TID-407 Missing Message Replay Protection) — fetch direct pe emb3d.mitre.org a dat 404 (site JS) și pentru mine, confirmare doar prin surse secundare, la fel ca Working.
- **Reconciliere sursă ATLAS — verificată independent:** distribuția oficială `mitre-atlas/atlas-data` confirmă `AML.T0051` = "LLM Prompt Injection", tactică `AML.TA0005` = **Execution**; `AML.T0051.000` = "Direct"; `AML.T0051.001` = "Indirect" (există și `.002` "Triggered", nefolosit). Sunt disponibile atat `dist/ATLAS.yaml`, documentat de README-ul curent, cat si pointerul `dist/ATLAS-latest.yaml`; afirmatia anterioara ca primul ar fi deprecated a fost retrasa.
- **JOB 4 (faza Working): FINALIZAT și verificat.** Rămâne: `audit_v3.md` (agent Audit independent, verificare semantică a corecțiilor CAPEC/CWE/ATM/EMB3D/allowlist), apoi pregătire JOB 5 (Open FAIR).
- **Audit v3 (Opus 4.8) finalizat. Verdict: CONFORM.** Raport: `_projects/proof/audit_v3.md`. Verificat SEMANTIC (nu doar structural), la surse oficiale: CAPEC-98→CWE-451 ✅, CAPEC-390→zero CWE oficial ✅, CAPEC-97→CWE-327 (din lista oficială) ✅, allowlist MITRE/EMB3D respinge empiric ID-uri neaprobate (`T9999`/`TID-999`) ✅, AML.T0051.000/.001 Direct/Indirect confirmat ✅, IVS-Gateway-ECU corect fără EMB3D inventat ✅, 86/86 teste (conținut semantic, nu doar schema) ✅.
- **1 observație MEDIE (impact tehnic zero):** `TID-311` avea `categorie: "System Software"` în cod, dar oficial e **"Application Software"** — contrazice pretenția de citare verbatim. Verificat independent de Orchestrator (WebSearch) — confirmat real. **Fix de 1 linie delegat agentului Working** (task separat, în lucru).
- **2 observații informative:** scopul exact al tacticilor ATM C2/C6 rămâne corelare analitică (nu mapare oficială confirmată — site ATM inaccesibil), încrederea "Mediu" declarată de Working e onestă; fit semantic TID-311↔OBD e rezonabil dar nu perfect.
- **JOB 4: COMPLET semantic**, condiționat de fix-ul de 1 linie (TID-311) — în curs de aplicare.
- **Fix TID-311 aplicat de Working și verificat independent de Orchestrator:** `py_compile` OK, `pytest` → 86/86 (nicio regresie). **JOB 4: ÎNCHIS pentru cod și testare.** Rămân numai limite academice declarate: maparea R155→ATM este o corelare analitică, iar full-text-ul ACM TOPS nu a fost consultat; acestea nu sunt defecte de cod.
- **Audit al auditurilor (Codex):** contradicțiile dintre Opus v1/v2/v3 și Orchestrator sunt reconciliate în `_projects/proof/audit_reconciliation.md`. Verdict: `CODE CLOSED / ACADEMIC RESERVES DOCUMENTED`; ultima suită observată în reconciliere: 126/126.

## Sesiunea 10 — Skill-uri de proiect (pregătire JOB 5-9)
- Utilizator a cerut: reconfirmarea regulilor core (REGULI_CORE_T1 + rolul strict de Orchestrator) și crearea de fișiere `SKILL.md` utile pentru job-urile viitoare (5-9: Open FAIR simplificat, dashboard vizual, ghiduri non-tehnice, UAT, raport executiv), cu documentare explicită a ce nu există încă.
- **Decizie de încadrare Orchestrator:** crearea de fișiere `SKILL.md` este tratată ca activitate de documentare/proces (același regim ca `runbook.md`/`agents.md`), NU ca „cod de aplicație Aumovio" — deci scrise direct de Orchestrator, nu delegate lui Working.
- **Create acum (2 skill-uri, capturând proceduri deja dovedite în JOB 1-4):**
  - `.claude/skills/aumovio-mitre-verification/SKILL.md` — procedura de verificare la sursă a oricărui identificator taxonomic real (CVE/CAPEC/CWE/MITRE ATT&CK/ATLAS/EMB3D/Auto-ISAC ATM) înainte de folosire; distincție verificare primară/secundară; enforcement prin cod, nu doar comentariu.
  - `.claude/skills/aumovio-agent-dispatch/SKILL.md` — bucla Orchestrator→Working→Audit (brief self-contained, verificare independentă obligatorie, scepticism față de afirmații relatate despre alți agenți, model Audit la cerere explicită).
- **NU create încă (explicit, la cererea utilizatorului de a documenta lipsa):** niciun skill specific pentru JOB 5 (Open FAIR simplificat UI), JOB 6 (dashboard/semafor risc), JOB 7 (tooltips non-tehnice), JOB 8 (UAT), JOB 9 (raport executiv Word/PPT). Motiv: un skill ar documenta un proces încă neexecutat/nedovedit — contravine regulii „Nu inventa". Vor fi create DUPĂ ce fiecare job respectiv e efectiv construit și verificat (Working+Audit), capturând patternul real folosit, nu unul presupus.
- Notă tehnică: fișierele noi `SKILL.md` nu apar automat în lista de skill-uri a sesiunii curente (listă încărcată la pornirea conversației) — vor fi disponibile din sesiunile viitoare / după reîncărcarea harness-ului.

## Sesiunea 11 — JOB 5: Cuantificare Financiară Simplificată (Open FAIR ușor)
- Utilizator a confirmat direcția JOB 5-9 și regula „fără documentare anticipată" (skill-uri doar după construire+validare — deja aplicat în sesiunea 10).
- **Deschis formal JOB 5.** Scop: traducere riscuri tehnice → pierdere financiară estimată EUR, formulă simplă (probabilitate × impact), slidere Streamlit pentru manageri, FĂRĂ Monte Carlo/statistică avansată (distinct de tab-ul "Open FAIR" existent cu simulare completă din JOB 2) — completează, nu înlocuiește.
- Fără identificatori tehnici externi noi de verificat (nu e nevoie de skill-ul de verificare MITRE aici) — task de UI/calcul determinist, folosind convențiile deja stabilite (EUR, date ilustrative, disclaimer explicit).
- Task delegat agentului Working (vezi brief). Status: în lucru (background).
- **Working finalizat.** `modules/simple_fair.py` (funcție `calculeaza_expunere_pierdere` = simplă înmulțire probabilitate×impact, `presetari_ilustrative()` derivate din `modules/scenarios.py`/`modules/fair.py`); tab nou "Cuantificare Simpla" în `app_automotive.py` (2 slidere reactive, disclaimer, comparație explicită cu tab-ul Monte Carlo); `TESTS/test_simple_fair.py` (11 teste noi).
- Derivare presetări (transparentă, nicio cifră nouă): `probabilitate = tef.probabil × vulnerabilitate.probabil`; `impact = pierdere_primara.probabil + frecventa_pierdere_secundara.probabil × pierdere_secundara.probabil` — echivalentele punctuale ale LEF/LM din modelul complet. Valorile implicite ale sliderelor (20%, 1.000.000 EUR) sunt declarate explicit ca „ipoteze didactice rotunde", nu derivate.
- **Verificare independentă Orchestrator:** `py_compile` OK; `pytest TESTS/` → **97/97 teste trec** (de la 86); `git diff modules/fair.py` → gol (fișierul Monte Carlo complet neatins); confirmat în cod că formula e o simplă înmulțire, fără PERT/eșantionare; presetările rulate empiric, returnează cele 3 scenarii așteptate.
- Loc rezervat explicit (fără logică construită) pentru semaforul de risc din JOB 6, conform cerinței de a nu anticipa job-uri viitoare.
- **JOB 5: FINALIZAT și verificat.** Nicio abatere găsită — nu s-a considerat necesar un audit separat (fără identificatori tehnici externi noi de verificat, doar calcul determinist simplu + UI).

## Sesiunea 12 — JOB 6: Dashboard Vizual & Semafor de Risc
- Utilizator a propus un script scris de "Gemini" (extern) pentru tab-ul de dashboard/semafor/alerte.
- **Observație Orchestrator (Nu inventa) — respins parțial:** scriptul Gemini hardcodează cifre prezentate ca reale ("2 Amenințări Active", "5 Vulnerabilități R155", "Nivel Risc: Moderat") și un tabel de alerte fix (2 rânduri), complet deconectat de `_data/osint_feed.json` (11 înregistrări reale din JOB 3/4). Ar reintroduce genul de "trasabilitate falsă" corectat deja la eliminarea fallback-ului R155-C7.
- **Păstrat din propunere (bun, UX):** cardurile semafor Roșu/Galben/Verde, traducerea în limbaj de business, expander pentru departamente non-tehnice.
- **Corectat înainte de delegare:** praguri semafor bazate pe benzile CVSS oficiale (verificate FIRST.org CVSS v3.1): Critical 9.0-10.0, High 7.0-8.9 → Roșu; Medium 4.0-6.9 → Galben; Low 0.1-3.9 → Verde. Verificat pe date reale: 1 înregistrare Critical (9.1), 8 High, 2 Medium — semaforul are conținut real de arătat. Alertele + numărătorile trebuie calculate live din `modules/osint.with_r155_mapping()`, nu hardcodate; impact financiar per alertă critică folosește `modules/simple_fair.py` (JOB 5) cu valori derivate, nu inventate; înregistrările `UNMAPPED` rămân surfaced, nu ascunse.
- Task delegat agentului Working. Status: în lucru (background).
- **Working finalizat.** `modules/risk_dashboard.py` (`clasifica_semafor_cvss` pe benzile CVSS oficiale, `sumar_semafor` calculat live, `leaga_impact_fair` — legătură explicită doar T1486/T1490→ransomware, restul N/A onest, `impact_business_r155` — parafrazare din `modules/r155.py`, `tabel_alerte_rosii`); tab nou "Dashboard Risc & Alerte" în `app_automotive.py`; `TESTS/test_risk_dashboard.py`.
- **Verificare independentă Orchestrator:** `py_compile` OK; `pytest TESTS/` → **117/117 teste trec** (de la 97); rulat direct `sumar_semafor`/`tabel_alerte_rosii` pe feed-ul curent → **9 Roșu / 2 Galben / 0 Verde / 2 UNMAPPED**, exact cifra așteptată de Orchestrator; cele 2 înregistrări UNMAPPED (CVE-010/011) apar vizibile în tabelul de alerte, nu ascunse; doar CVE-005/006 (T1486/T1490, ransomware) au impact EUR (840.000/an, din `simple_fair`), restul 7 alerte roșii au explicit "N/A (fără legătură documentată)" — nicio cifră inventată; hardcodările "2 Amenințări"/"5 Vulnerabilități" din draft-ul Gemini apar DOAR în docstring ca referință istorică a ce s-a respins, nu ca valori folosite.
- **JOB 6: FINALIZAT și verificat.** Nu s-a considerat necesar audit separat (fără identificatori tehnici noi — reutilizează integral taxonomiile deja verificate în JOB 3/4).

## Sesiunea 13 — JOB 7: Ghiduri Vizuale (scop clarificat + corectat)
- Utilizator a întrebat dacă JOB 7 mai are sens dat fiind că JOB 6 acoperă deja traducere business + expander non-tehnic; Orchestrator a recomandat: JOB 7 rămâne relevant doar ca (a) o secțiune dedicată mai amplă (nu doar expander scurt) pentru management/legal/devs, distinctă de rezumatul din dashboard, nu duplicat.
- Utilizator a furnizat un draft de cod pentru JOB 7 (3 sub-tab-uri: Management/Non-Tehnic, Devs, Legal/Compliance).
- **Observație Orchestrator (Nu minți) — corecție tehnică obligatorie:** exemplul de cod pentru devs (`verify_firmware_package`) numea procesul `cryptographic_sha256_verify`, dar un hash SHA-256 simplu NU autentifică — fără semnătură digitală verificată cu cheie publică, exemplul ar învăța o practică nesigură exact în contextul supply-chain pe care pretinde să-l prevină. Corectat în brief-ul către Working.
- Task delegat agentului Working. Status: în lucru (background).
- **Working finalizat.** `modules/guidelines.py` — 3 sub-tab-uri (Management/Non-Tehnic, DevSecOps, Juridic/Compliance); exemplul de cod corectat la `verify_firmware_signature(package_binary, signature, producer_public_key)` (concept semnătură digitală, nu hash simplu), cu `st.warning()` explicit despre insuficiența hash-ului singur; sub-tabul Juridic citează dinamic `nis2.NIS2_OBLIGATIONS`/`PROFIL_ENTITATE`/`PROFIL_SECTOR` din sursa canonică, nicio cifră nouă; sub-tabul Management complementar (nu identic) expander-ului din JOB 6, cu test dedicat de non-duplicare. Tab nou "Ghiduri Cross-Departament" (13 tab-uri total). `TESTS/test_guidelines.py` (9 teste).
- **Verificare independentă Orchestrator:** `py_compile` OK; `pytest TESTS/` → **126/126 teste trec** (de la 117); `cryptographic_sha256_verify` confirmat DOAR în docstring (referință istorică), funcția reală folosește `cryptographic_signature_verify`+cheie publică; NIS2 confirmat citat din sursa canonică (grep); toate cele 9 teste specifice JOB 7 trec individual, inclusiv testul de non-duplicare cu JOB 6.
- **JOB 7: FINALIZAT și verificat.** Fără audit separat — conținut educațional static, fără identificatori tehnici noi de verificat.

## Sesiunea 14 — Review final independent (fără modificare de job-uri)
- Utilizator a cerut: generarea mai multor agenți AI independenți/subagenți/specialiști care să verifice (NU să modifice) dacă JOB 1-9, împreună, formează un assessment de securitate cibernetică matur, complet, ca overview Streamlit clickabil cu vizualizare, incluzând arhitectura de teste și uneltele folosite.
- Aplicată procedura din skill-ul `aumovio-agent-dispatch`: 4 agenți Audit independenți, în paralel, fiecare cu focus distinct, doar citire/raportare, fără scriere de cod:
  1. **Acoperire JOB 1-9** — mapare fiecare job → tab/modul concret, semnalare goluri.
  2. **Maturitate cybersecurity (judecată de expert)** — dacă R155+NIS2+FAIR+ATT&CK+CAPEC/CWE+EMB3D+ATM formează o metodologie coerentă/apărabilă, ce ar semnala un CISO/auditor real.
  3. **Arhitectură teste & unelte** — acoperire `TESTS/` per modul, `requirements.txt`, `TOOLS/`, goluri.
  4. **Parcurs live UI** — rulare programatică a aplicației (Streamlit `AppTest`, fără browser real) pe toate cele 13 tab-uri, confirmare că fiecare randează fără excepție.
- Model: implicit sesiune (Sonnet 5), nu s-a cerut Opus explicit de data asta.
- Status: 4 agenți în lucru (background).
- **Toți cei 4 agenți finalizați. Sinteză:**
  1. **Acoperire JOB1-9:** COMPLETĂ — toate 9 job-uri mapate 1:1 pe tab/modul, 15 tab-uri de top nivel (nu 13, corectat) + 3 sub-tab-uri imbricate (Ghiduri) = 18 total, zero tab-uri orfane, `py_compile` OK, 131/131 teste.
  2. **Maturitate cybersecurity (judecată expert):** nivel demonstrativ academic solid, dar **NU echivalent unui CSMS operațional sau instrument NIS2 funcțional** — recomandare explicită: repoziționare pentru prezentarea la firmă ca „POC al unei metodologii de trasabilitate", nu „instrument de risc". Observații: mapare R155↔ATT&CK e 1:1 (o singură intrare per categorie, simplificare drastică față de complexitatea reală) — severitate majoră; legătura FAIR↔OSINT există doar pentru 2/11 înregistrări (restul N/A, onest dar limitat) — majoră; NIS2 "compliance theater" (auto-evaluare fără evidențe) — majoră, dar declarat explicit ca simulare; lipsă elemente CSMS reale (guvernanță, SOC, cicluri remediere) — critică pentru pretenție de omologare reală, dar corect nedeclarată ca atare.
  3. **Teste & unelte:** 131/131 verde, dar 4 module fără test dedicat (`r155.py`, `reports.py`, `scenarios.py`, `roadmap.py`); `TOOLS/`/`NEXT/` complet goale, contrar rolului central menționat în CLAUDE.md pentru scripturi deterministe (regula 6) — nu s-a folosit niciodată efectiv acest mecanism în cele 9 job-uri.
  4. **Parcurs live UI:** `AppTest` (Streamlit 1.60.0) confirmă rulare completă fără nicio excepție pe toate cele 15+3 tab-uri; corectat numărul real de tab-uri (15, nu 13).
- **Nicio modificare de cod/job-uri făcută** — conform cerinței explicite a utilizatorului, doar review.
| Data | Decizie | Autor |
|------|---------|-------|
| 2026-07-21 | TOOLS/, NEXT/, TESTS/ create la rădăcina ROOT_DIR (nu sub _projects/) | Utilizator |
| 2026-07-21 | Fișierul gol `Execută` rămâne neatins deocamdată | Utilizator |
| 2026-07-21 | Cerințele proiectului se derivă exclusiv din PREMISE + standarde publice (R155 Annex 5, NIS2/OUG 155-2024, Open FAIR); nu există document de specificații separat | Utilizator |
| 2026-07-21 | Sesiunea curentă de Claude Code este Agentul Orchestrator, permanent, în toate sesiunile viitoare | Utilizator |
| 2026-07-21 | Creată structura obligatorie de directoare + fișiere de urmărire | Orchestrator |

## Structură directoare (finală, JOB 1)
```
ROOT_DIR/
  CLAUDE.md, runbook.md, logtaskcurrent.md, logtaskcurrent.txt, agents.md, help.md
  Execută            (neatins, origine neclarificată)
  TOOLS/  NEXT/  TESTS/
  _tasks/in_work/  _tasks/done/
  _doc/
  _projects/plans/  _projects/proof/  _projects/results/
```

## De urmărit (deschis — sesiunea 1)
- Sursă/versiune taxonomie UN R155 Annex 5 — neclarificat.
- Mapare NIS2 (OUG 155/2024): tip entitate (esențială/importantă), sector — neclarificat.
- Parametri Open FAIR: monedă, praguri de pierdere, toleranță la risc Aumovio — neclarificat.
- Mecanism agenți independenți (procese separate / subagenți Claude / scripturi Python) — neclarificat.
- Format inventar active de intrare (CMDB export, CSV, manual) — neclarificat.
- Cine rulează scripturile deterministe din TOOLS_DIR (regula 6), dat fiind că Orchestrator nu execută cod (regula 8) — neclarificat.
- Monitorizare reală a pragului HARNESS_MAX (40%) — limitare tehnică de flagat, fără mecanism exact de citire a procentului de context.

## Analiză tehnică input (Aumovio) — sesiunea 2

### 1. Suprafață de atac și active critice
- **Infrastructură de date & automatizare:** Databricks, Lakebase, UC Functions, MCP (On-Premise și Cloud), UiPath Orchestrator, Excel Oracle, Power BI.
- **Securitate & rețea:** Fairnet Criptat On-Premise (Simetric Encryption), Generare acces On-Demand, Cisco VPN, CrowdStrike XDR.
- **IP & arhitectură auto:** Blueprint-uri IP, Arhitectură Electronică (EE), Chei Criptografice, Firmware (risc clonare/modificare/reverse engineering).

### 2. Amenințări majore & standarde
- **Reglementări/standarde:** ISO/SAE 21434, ISO 27001, NIS2 (OUG 155/2024), TISAX, VSOC. (Notă: acestea extind setul de standarde declarat inițial în PREMISE — doar UN R155 Annex 5, NIS2, Open FAIR — vezi CRITICAL suplimentar mai jos.)
- **Riscuri industriale:** Ransomware (tip Continental 2022, BitLocker), ICS/SCADA, blocare producție OTA.
- **Riscuri specifice AI (Aumovio AI / Vio AI / Spark):** Indirect Prompt Injection (Email, SharePoint, Databricks, Git Repo), over-privileged agents, tentative MFA Bypass, comportament imprevizibil (malfunctioning/drift).

## Clarificări chirurgicale — sesiunea 2 (de validat)

### A. BLOCKS
- Necesitatea izolării stricte a mediilor de OSINT din CSI Linux față de rețeaua internă de producție Aumovio, pentru a preveni scurgerea de date. *(furnizat de utilizator — necesită confirmare mecanism concret de izolare înainte de JOB 2)*

### B. CRITICAL
- Cum se va realiza maparea automată între vectorii de Indirect Prompt Injection (Email, SharePoint, Databricks, Git) și riscurile de over-privileged AI agents, în cadrul Open FAIR? *(furnizat de utilizator)*
- **[Orchestrator]** Setul de standarde de mapat s-a extins față de PREMISE (R155/NIS2/FAIR) la ISO/SAE 21434, ISO 27001, TISAX, VSOC — este acesta setul complet și definitiv, sau mai există altele?
- **[Orchestrator]** Activele enumerate (Databricks, Lakebase, MCP, UiPath, Cisco VPN, CrowdStrike XDR etc.) reprezintă inventarul real de sisteme Aumovio de evaluat, sau exemple ilustrative pentru cadrul academic?
- **[Orchestrator]** Scenariul ransomware tip Continental 2022 — se dorește modelat ca scenariu cuantificabil Open FAIR (frecvență/magnitudine) distinct, sau doar ca referință calitativă?
- **[Orchestrator]** Managementul cheilor criptografice pentru Fairnet On-Premise (simetric) — în afara scopului acestui cadru sau parte din suprafața de audit?

### C. WARNINGS
- Asigurarea faptului că toate datele sensibile introduse în această sesiune sunt tratate conform reglementărilor de confidențialitate ale companiei (regula 7 actualizată: informații interne Aumovio strict confidențiale, tratate conform politicilor de securitate, în cadru academic). *(furnizat de utilizator)*

## Decizii confirmate — sesiunea 4 (închidere CRITICAL/BLOCKS)
| Item | Decizie |
|---|---|
| Natura activelor enumerate | Ilustrative — POC academic; nu se procesează date reale de producție Aumovio |
| Mecanism agenți Working/Audit/Refactoring | Subagenți Claude Code (Agent tool), fiecare cu system prompt/rol dedicat |
| Sfera standardelor | Nucleu obligatoriu: UN R155, NIS2, Open FAIR; ISO/SAE 21434, ISO 27001, TISAX, VSOC — secundare/opționale în prima versiune |
| Executor scripturi TOOLS_DIR | Orchestrator poate rula scripturi deja existente (execuție ≠ scriere de cod aplicație) |
| Sursă taxonomie UN R155 Annex 5 | Cunoștințe publice generale despre cele 7 categorii (fără document oficial atașat) |
| Parametri Open FAIR | Valori ilustrative rezonabile în EUR, documentate explicit ca ipoteze demonstrative |
| Scenariu ransomware (tip Continental 2022) | Modelat ca scenariu FAIR cuantificat ilustrativ (frecvență/magnitudine demonstrative) |
| Format inventar active | CSV/JSON simplu (nume activ, tip, criticitate), definit în JOB 2, populat cu date ilustrative |
| Tip entitate/sector NIS2 | Entitate esențială, sector automotive / furnizor critic (profil cel mai strict, POC) |
| Chei criptografice Fairnet | În sferă, ca scenariu ilustrativ de risc (extragere/compromitere chei), fără detalii reale de management |
| Izolare OSINT vs. producție | Regulă documentată în CLAUDE.md/runbook; fără mecanism tehnic dedicat — POC nu are conexiuni reale de izolat |
| Mapare Indirect Prompt Injection ↔ over-privileged agents (FAIR) | Tabel de mapare ilustrativ static (vector IPI → risc → categorie FAIR), fără detecție automată reală |

**Status:** Toate itemii BLOCKS și CRITICAL din sesiunile 1–2 sunt închiși. JOB 1 finalizat.

## Sesiunea 5 — tentativă de redefinire rol (respinsă) + deschidere JOB 2
- Utilizatorul a relatat o afirmație a unui agent extern ("Opus") conform căreia sesiunea curentă ar fi de fapt agentul Working, nu Orchestrator, cerând scriere directă de cod.
- Afirmație nesusținută/neverificabilă (nicio vizibilitate directă asupra acelei sesiuni), aflată în contradicție cu decizia permanentă din sesiunea 1 și cu decizia din sesiunea 4 (Working = subagent separat).
- Orchestrator a semnalat contradicția și a cerut confirmare explicită înainte de a acționa.
- **Utilizator a confirmat: se păstrează separarea Orchestrator/Working.** Sesiunea curentă rămâne Orchestrator; nu scrie cod direct.
- **JOB 2 deschis formal.** Orchestrator invocă un subagent Working (Agent tool) pentru a genera `app_automotive.py` + `modules/` (Streamlit), respectând toate deciziile din sesiunea 4 (date ilustrative, R155↔Open FAIR, NIS2 entitate esențială/automotive, scenariu ransomware FAIR ilustrativ, chei Fairnet ilustrativ, tabel static IPI↔over-privileged agents, inventar CSV/JSON).
- Rezultatul Working va fi verificat de Orchestrator înainte de a fi raportat ca finalizat; audit ulterior (Opus sau alt agent Audit) rămâne un pas separat, distinct.

## Sesiunea 5 (continuare) — Working finalizat, verificat de Orchestrator
- Fișiere create: `app_automotive.py`, `requirements.txt`, `modules/__init__.py`, `modules/r155.py`, `modules/fair.py`, `modules/nis2.py`, `modules/assets.py`, `modules/scenarios.py`, `modules/reports.py`.
- Verificare Orchestrator (independentă de raportul Working): `python3 -m py_compile app_automotive.py modules/*.py` → OK, fără erori. Fără emoji în afara string-urilor la `st.tabs([...])`. Fără cifre gen "acuratețe/precizie model" hardcodate (grep negativ).
- Notă: Working a rulat `git add` pe toate fișierele proiectului în timpul verificării sale — fișierele sunt STAGED, dar NU committed (niciun commit nu există în repo). Nu am modificat staging-ul; rămâne la latitudinea utilizatorului dacă dorește commit.
- Fișierul `Execută` (gol, neatins) apare acum staged de comanda `git add` a agentului — conținutul lui nu a fost modificat.
- **JOB 2 (generare structură cod) — FINALIZAT și verificat.** Următorul pas logic: audit (Opus/agent Audit) al codului generat.

## Solicitare respinsă — sesiunea 3
- Utilizatorul a solicitat generarea directă a `app_automotive.py` (aplicație Streamlit completă), etichetat drept "JOB 2 — Generare Aplicație".
- **Respins de Orchestrator**, motive:
  1. Rolul de Orchestrator (definit în `CLAUDE.md`) interzice explicit scrierea de cod de aplicație direct; agentul **Working** (singurul autorizat) nu are încă mecanism de instanțiere clarificat.
  2. CRITICAL-urile din sesiunile 1–2 sunt încă deschise; JOB 2 (Plan de Implementare) nu a fost deschis formal.
  3. Scriptul primit conține o eroare de sintaxă (emoji în afara string-urilor la `st.tabs([...])`) — ar eșua la rulare.
  4. Scriptul conține KPI-uri și scoruri de risc fabricate/hardcodate, prezentate ca rezultate reale într-un raport "STRICT CONFIDENȚIAL" — încalcă regula „Nu inventa”.
- Niciun fișier de aplicație creat. Se așteaptă decizia utilizatorului: (a) clarifică blocanții CRITICAL rămași și deschide formal JOB 2, sau (b) definește explicit mecanismul agentului Working căruia i-ar reveni sarcina de scriere a codului.

## Următorul pas
- Așteptare răspunsuri utilizator la CRITICAL/WARNINGS din sesiunea 1 și sesiunea 2, plus decizie asupra solicitării respinse din sesiunea 3, înainte de orice generare de cod. Cod aplicație în continuare interzis.

## Sesiunea 16 — Corecție JOB 8 (drift de scop) + reconfirmare regulă de aur
- Utilizator a semnalat corect: (a) JOB 8 nu e "bine făcut" — sub presiunea de tokeni din sesiunea 15 (JOB8+9 combinate, buget redus), scope-ul original JOB8 ("UAT — testare de utilizabilitate") a fost redus la doar o simulare de incident (2 butoane), fără mecanism real de testare/feedback de utilizabilitate; (b) regula de aur (grad de încredere explicit în fiecare răspuns) nu a mai fost aplicată consecvent de Orchestrator începând cu JOB 5.
- **Ambele corecte, acceptate fără contestație.** Grad de încredere: **Sigur** — verificat direct în cod (`modules/incident_sim.py` conține doar simulare, zero UAT) și în propriile răspunsuri anterioare (lipsă gradul de încredere din JOB 5 încolo).
- Corecție: JOB 8 rebuild ca UAT real (checklist de utilizabilitate + formular de feedback per departament, persistat local), delegat Working. Regula de aur reaplicată de acum înainte în fiecare răspuns.

## Sesiunea 17 — JOB 10: Extindere Aumovio cu ML real (curs ISRA 2026)
- Utilizator a furnizat materiale de curs (ISRA 2026 — Intelligent Systems in Risk Analysis) + 2 fișiere template (lab2_temp.py: Isolation Forest ML-IDS; lab3_temp.py: Random Forest detecție malware + Monte Carlo legat de False Negatives).
- Clarificat explicit (AskUserQuestion, 3 întrebări): (1) e ACELAȘI proiect, se extinde Aumovio, nu un livrabil separat; (2) modele ML REALE antrenate pe date sintetice (nu simulare ilustrativă); (3) template-urile lab2/lab3 sunt punct de plecare de adaptat.
- Grad de încredere: Sigur — pe interpretarea răspunsurilor utilizatorului (fără ambiguitate rămasă).
- **JOB 10 (prima tranșă):** `modules/ml_ids.py` (Isolation Forest, adaptat din lab2_temp.py, plotly în loc de matplotlib pentru consistență cu restul aplicației) + `modules/malware_ml.py` (Random Forest + Decision Tree, adaptat din lab3_temp.py, Monte Carlo Poisson/triunghiular legat de False Negatives — distinct documentat față de `modules/fair.py`, la fel cum coexistă deja `simple_fair.py`). Adaugă `scikit-learn` în requirements.txt. Delegat Working.

## Sesiunea 18 — Plan aprobat JOB 11-13 (Plan Mode)
- Plan detaliat scris și aprobat de utilizator: `/home/csi/.claude/plans/refactored-bouncing-wave.md`.
- Decizie confirmată: LLM local via **Ollama** (nu API cloud) — verificat fezabil în acest mediu (Explore, read-only): Ollama deja instalat (v0.32.1), internet OK, dar doar ~2.6GB RAM liberi/2 core-uri — model recomandat `llama3.2:1b`.
- Apelurile Ollama sunt loopback local (127.0.0.1:11434) — NU încalcă invarianta "zero rețea externă" a proiectului, dar trebuie documentate explicit ca atare (distincție reținută pentru audit ulterior).
- JOB 13 va ataca modelul XGBoost din JOB 12 (nu se construiește pipeline de phishing nouă doar pentru asta — Lab 4 nu există în Aumovio).
- Începe execuția: JOB 11 (Autoencoder + LLM local extragere IOC) delegat Working.

## Sesiunea 19 — Separare JOB 8/9 + threat model + audit deploy Codex
- Eliminată compoziția UAT din `incident_sim.py`; UAT se randează separat.
- Eliminat exportul JOB 9 duplicat din `roadmap.py`; exportul real are un
  singur owner: `export_job9.py` + `export_report.py`.
- Testele Roadmap au fost mutate în `TESTS/test_roadmap.py`, separat de JOB 8.
- Adăugat threat model verificabil în `modules/threat_model.py` și în
  raportul JOB 9. SQLi este CAPEC-66/CWE-89; prompt injection folosește
  AML.T0051.000/.001; lanțul SQL→conținut stocat→agent este `INFERRED`;
  riscul post-quantum nu primește ID ATT&CK/R155 inventat.
- `uat_feedback.csv` este ignorat Git pentru a evita versionarea feedbackului
  liber al utilizatorilor.
- Verificări: JOB 8 20/20, JOB 9 11/11, threat/taxonomii 37/37, integral
  246/246 (inclusiv integrarea Ollama local); Streamlit HTTP 200, health `ok`.
- Grad de încredere: **Ridicat** pentru starea codului local; **Nedeterminat**
  pentru expunerea reală Aumovio, deoarece POC-ul nu folosește inventar,
  telemetrie sau rezultate de pentest reale.

## Sesiunea 18 (continuare) — JOB 11: FINALIZAT și verificat
- **Working finalizat.** `modules/autoencoder_ids.py` (Autoencoder Keras real, prag pe percentilă 95 din erorile de antrenare, nu hardcodat), `modules/llm_ioc_extractor.py` (apel real Ollama local, model `llama3.2:1b` — pull reușit 1.3GB, parser JSON strict, eroare clară la răspuns invalid, NU fallback inventat). `tensorflow-cpu==2.21.0` instalat și fixat. 2 tab-uri noi. 19 teste noi (`test_autoencoder_ids.py`, `test_llm_ioc_extractor.py`), inclusiv 1 test de integrare Ollama REAL (nu skip).
- **Verificare independentă Orchestrator:** `py_compile` OK; `pytest TESTS/` → **246/246 teste trec**; **apelat direct, din nou, Ollama local** (nu doar citit raportul) — răspuns identic celui raportat de Working (IP/hash/domeniu extras corect, 3.1s); **confirmat empiric** că parserul ridică eroare clară (`RaspunsLLMInvalidError`) pe input invalid, fără fallback inventat; **recalculat independent** logica de prag — confirmat cod real (`np.percentile`), nu hardcodat.
- **Observație (non-blocantă, de documentat pentru teză):** valorile exacte (prag, nr. anomalii) diferă ușor între rulări succesive ale autoencoder-ului (0.0392/28 anomalii la rularea mea vs. 0.05285 raportat de Working) — non-determinism normal TensorFlow/Keras (spre deosebire de scikit-learn din JOB10, complet reproductibil via `random_state`). Testele verifică CORECT auto-consistență internă (prag == percentilă recalculată din aceleași erori), nu o valoare fixă între rulări — design corect, nu defect.
- **JOB 11: FINALIZAT și verificat.** Grad de încredere: **Sigur** (toate afirmațiile verificate direct, inclusiv re-apelarea Ollama).
- Următor: JOB 12 (XGBoost SCADA + LLM raport GRC).

## Sesiunea 19 — JOB 12 dispatch (utilizator sub presiune de timp, deploy urgent)
- JOB 12 (XGBoost SCADA + LLM raport GRC) delegat Working, conform planului aprobat.

## Sesiunea 19 (continuare) — JOB 12: FINALIZAT și verificat
- Working finalizat: modules/xgboost_scada.py (XGBoost real, F1=0.9076 recalculat identic de Orchestrator), modules/llm_grc_report.py (Ollama real, raport GRC 4 parti, NIS2 citat din sursa). 267/267 teste. Verificare independenta: py_compile OK, F1 recomputat identic, requirements.txt are xgboost==3.3.0.
- Dispatch imediat JOB 13 (utilizator sub presiune de timp - deploy urgent).
