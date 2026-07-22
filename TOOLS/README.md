# TOOLS/ — stare și clarificare

## De ce e gol acest director
Conform `CLAUDE.md` (regula 6), `TOOLS/` e rezervat pentru **scripturi Python deterministe** pe care Orchestrator le poate invoca (nu scrie) pentru calcule reproductibile (ex. mapări R155/NIS2, calcule Open FAIR). Review-ul independent din sesiunea 14 a confirmat: acest mecanism **nu a fost folosit efectiv** în niciunul din JOB 1-9 — toată logica (inclusiv cea determinist-calculabilă, ex. `modules/fair.py`, `modules/simple_fair.py`, `modules/risk_dashboard.py`) a fost implementată direct ca module ale aplicației Streamlit, importate de `app_automotive.py`, nu ca scripturi separate rulate de Orchestrator. Rămâne un gol arhitectural onest, nu o omisiune ascunsă.

## Stack de unelte / agenți folosiți în acest proiect

Distincție importantă: **confirmat de Orchestrator** (observat direct în această conversație — cod scris, commit-uri, script-uri primite) vs. **raportat de utilizator** (menționat ca folosit în afara acestei sesiuni, neobservat direct de Orchestrator).

### Confirmat de Orchestrator
| Unealtă | Rol în proiect |
|---|---|
| **Claude Sonnet 5** | Agentul Orchestrator (această sesiune, permanent) + majoritatea instanțelor agentului Working (subagenți Claude Code, model implicit moștenit) |
| **Claude Opus 4.8** | Agentul Audit pentru verificări de rigoare mai mare — ales explicit de utilizator pentru `audit_v2.md` (JOB 3 extins) și `audit_v3.md` (JOB 4, verificare semantică) |
| **Codex** | Evidențiat indirect: 4 commit-uri git reale sub identitatea utilizatorului (`DariusFC`), intrări de log „REFACTORING CODEX" (`.gitignore` hardening, compatibilitate `requirements.txt`, pregătire `_data/`) — a operat direct pe repo, în afara acestei sesiuni de Claude Code |
| **Gemini** | A produs draft-ul de cod respins parțial pentru JOB 6 (dashboard/semafor) — cifre hardcodate identificate și înlocuite cu calcul live din feed-ul sintetic local |
| **"AI Audit Refactory" / "Opus" extern** | Menționat de utilizator ca sursă a unor constatări (ex. erorile CAPEC/CWE din JOB 4) — verificate independent de Orchestrator la surse oficiale înainte de a fi acceptate, nu luate de bun |

### Raportat de utilizator (neconfirmat direct de Orchestrator — nicio evidență observată în această conversație a rolului lor exact)
| Unealtă | Notă |
|---|---|
| **Grok** | Menționat de utilizator; rolul exact în proiect nu a fost observat de Orchestrator în cod/log-uri — de precizat dacă e relevant |
| **Llama local** | Menționat pentru scenarii de confidențialitate (procesare locală a datelor sensibile Aumovio, fără expunere către API-uri cloud) — nicio evidență de output generat de acest model observată direct de Orchestrator |
| **CSI Linux (VirtualBox)** | Mediul de execuție declarat în `CLAUDE.md`/PREMISE pentru sesiunea Orchestrator; unelte specifice CSI Linux (OSINT, pentest) nu au fost invocate direct de Orchestrator în acest proiect — Orchestrator a folosit doar Bash/Python/WebFetch/WebSearch din mediul Claude Code |

*Dacă vrei detaliat rolul exact al Grok/Llama/uneltelor CSI Linux (ex. ce task specific au rezolvat), spune-mi și actualizez tabelul — nu presupun eu ce au făcut.*

## Surse/referințe verificate (taxonomii externe folosite în cod)

| Standard/taxonomie | Sursă folosită pentru verificare | Tip verificare |
|---|---|---|
| UN R155 Annex 5 | Cunoștințe publice generale (fără document oficial atașat, decizie sesiunea 4) | N/A — declarat explicit ca atare |
| NIS2 / OUG 155-2024 | `legislatie.just.ro/Public/DetaliiDocument/293121`, forma consolidata 06.07.2026 | **Primara**, reverificata direct |
| Open FAIR | Model standard (Factor Analysis of Information Risk), valori ilustrative EUR | Metodologic, nu date reale |
| MITRE ATT&CK (Enterprise) | `attack.mitre.org/techniques/<ID>` — T1486, T1490, T1133, T1078, T1530, T1190, T1195 | **Primară**, verificată direct |
| MITRE ATT&CK for ICS | `attack.mitre.org/techniques/<ID>` — T0828, T0831 | **Primară**, verificată direct |
| MITRE ATLAS | `raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml` — AML.T0051, .000, .001 | **Primară** (UI JS-rendered inaccesibil, folosită distribuția oficială machine-readable) |
| MITRE EMB3D | `emb3d.mitre.org/threats/<TID>.html` — TID-211, TID-311, TID-407 | **Primara**, pagini oficiale accesate direct |
| CAPEC | `capec.mitre.org/data/definitions/<ID>.html` — CAPEC-98, 390, 97 | **Primară**, verificată direct |
| CWE | Secțiunea "Related Weaknesses" din paginile CAPEC de mai sus | **Primară** |
| Auto-ISAC Automotive Threat Matrix (ATM) | `atm.automotiveisac.com` (parțial, UI JS-rendered) + whitepaper oficial (PDF) + surse secundare (blockharbor.io) | Mixt primară/secundară, încredere „Mediu" declarată explicit în cod |
| CVSS v3.1 (benzile de severitate pentru semafor JOB 6) | `first.org/cvss/v3-1/specification-document` | **Primară** |

Starea curenta a ID-urilor a fost reverificata la sursele de mai sus. Nu se
afirma retroactiv ca fiecare verificare istorica a precedat prima folosire;
snapshot-urile si corectiile sunt separate in rapoartele de audit.
