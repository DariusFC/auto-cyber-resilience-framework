# RUNBOOK — Aumovio Cyber Resilience Framework

## Status curent
- Fază: JOB 2 — FINALIZAT și AUDITAT (Opus / agent Audit). Remedieri aplicate de Working și re-verificate.
- Cod aplicație: `app_automotive.py` + `modules/{r155,fair,nis2,assets,scenarios,reports}.py` + `TESTS/` (22 teste, trec). Verdict audit: CONFORM.
- Ultima actualizare: 2026-07-21

## Audit v1 (Opus) — JOB 2
- Raport complet: `_projects/proof/audit_v1.md`.
- Verdict: **CONFORM**. Formule Open FAIR corecte (convergență Monte Carlo vs. analitic < 0.2%), R155 = 7 categorii fidele Annex 5, NIS2 = termene 24h/72h/1lună + profil entitate esențială, zero conexiuni de rețea, zero KPI fabricate.
- 6 observații ridicate → dispecerizate agentului Working → remediate → re-auditate (toate închise): teste unitare, requirements.txt, notă metodologică ALE, import mort `go`, typo `perdere_primara`, robustețe `validate_inventory`.
- 2 note reziduale de igienă → dispecerizate la Working → **remediate și re-auditate (închise)**: `.gitignore` creat + `__pycache__` scos din index (8 `.pyc`, surse intacte); compatibilitate `pandas==3.0.3`/`numpy==1.26.4` confirmată funcțională în mediu. Regresie: 22 teste trec.
- **JOB 2 + audit: COMPLET.** Rest git de comis (la decizia utilizatorului): surse `.py`, `TESTS/`, `.gitignore`, `requirements.txt`, `_projects/proof/audit_v1.md`, loguri. Niciun commit făcut încă.

## Decizii confirmate (JOB 1)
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
