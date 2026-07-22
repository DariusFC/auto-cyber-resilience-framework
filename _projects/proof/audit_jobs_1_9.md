# Audit transversal JOB 1–9 — reconciliere Sonnet/Opus/Orchestrator/Codex

Data: 2026-07-22

## Verdict executiv

**CONFORM TEHNIC CU O NECONCORDANTA DE SCOPE DESCHISA.** Codul curent
compileaza, toate cele **157/157** teste trec cu warnings Python tratate ca
erori, iar smoke-testul Streamlit randeaza 18 tab-uri/sub-tab-uri fara
exceptii. Aceasta inseamna 100% din testele existente, nu 100% corectitudine
sau conformitate operationala.

JOB 1–7 sunt implementate si revalidate dupa remedierile de mai jos. JOB 8
are acum si un smoke/UAT tehnic reproductibil, pe langa tab-ul de simulare.
JOB 9 ramane ambiguu: livrabilul actual este Roadmap + raport executiv
Markdown, in timp ce planul anterior il denumea explicit „raport executiv
Word/PPT”. Nu exista generator Word/PPT in repo, deci afirmatia anterioara
„toate JOB 1–9 mapate 1:1/complet” a fost prea larga.

## Status pe job

| Job | Dovezi curente | Verdict |
|---|---|---|
| 1 — analiza/plan | decizii si scope in runbook; documentele schelet au fost actualizate | PASS |
| 2 — aplicatie de baza | `app_automotive.py`, modulele R155/NIS2/FAIR/assets/reports | PASS |
| 3 — OSINT | 11 randuri sintetice, UNMAPPED vizibil, zero retea, validare la ingestie | PASS |
| 4 — taxonomii | allowlist MITRE/ATLAS/EMB3D, validare negativa si CAPEC/CWE cu statut/sursa | PASS cod; rezerve academice ATM/ACM declarate |
| 5 — cuantificare simpla | probabilitate x impact; conversie LEF→probabilitate corectata si ipoteza Poisson declarata | PASS |
| 6 — dashboard | numaratori derivate, severitati CVSS distincte, feed etichetat sintetic | PASS |
| 7 — ghiduri | semnatura digitala, termene OUG si profil juridic cu disclaimer | PASS |
| 8 — UAT / simulare | `TESTS/test_app_smoke.py` + `modules/incident_sim.py` | PASS tehnic; acceptanta umana nu poate fi simulata de pytest |
| 9 — raport Word/PPT / roadmap | raport Markdown existent + Roadmap; niciun export DOCX/PPTX | SCOPE MISMATCH — neinchis ca Word/PPT |

## Constatari confirmate si remediate

1. CVE-2026-AUMO-001 este acum `Telematics-Backend-Server` atat in JSON, cat
   si in seed; testul de regresie impiedica revenirea la numele de ECU.
2. Ingestia valida doar schema. Acum respinge si continut semantic invalid
   (`T9999`, domeniu sau tactica MITRE incoerenta) inainte de dashboard.
3. Tactica per rand este explicit „scenario-relevant”; validatorul permite
   numai o tactica din vocabularul tehnicii. T1078 a fost actualizat la
   vocabularul MITRE live din 12 mai 2026 (`Stealth`, nu vechiul
   `Defense Evasion`).
4. Formula JOB 5 trata `TEF × Vulnerabilitate` (frecventa LEF) drept
   probabilitate de cel putin un eveniment prin simpla taiere la 1. Acum
   conversia este `1-exp(-LEF)` si declara ipoteza Poisson. Expunerea
   ransomware curenta se recalculeaza la aproximativ **761.331 EUR/an**;
   vechea valoare 840.000 din loguri ramane doar rezultat istoric al formulei
   supersedate, nu KPI curent.
5. Validatorul FAIR respinge NaN/infinit, probabilitati in afara [0,1],
   pierderi negative si un numar invalid de iteratii.
6. Inventarul nu mai arunca `TypeError` pentru criticitate NaN sau indexuri
   textuale; raporteaza randurile invalide explicit.
7. Textele OUG au fost corectate de la „de la detectie” la „de la luarea la
   cunostinta”. Frecventa anuala a instruirii si testarii continuitatii nu
   mai este prezentata drept cerinta OUG fara baza. Profilul „entitate
   esentiala/automotive” este marcat ca ipoteza POC, inclusiv in raport.
8. Feed-ul sintetic nu mai este numit „date reale”. AI/ATLAS UNMAPPED este
   explicat fara force-fit R155. Critical si High raman acelasi semafor rosu,
   dar sunt afisate separat (1 Critical, 8 High in feed-ul curent).
9. Mesajele simulatoarelor nu mai pretind detectie automata la apasarea unui
   buton.
10. API-ul Streamlit depreciat `use_container_width` a fost inlocuit cu
    `width="stretch"`; avertismentele de compatibilitate au disparut.
11. Documentatia ATLAS nu mai afirma nefondat ca `dist/ATLAS.yaml` este
    deprecated; README-ul oficial curent il listeaza ca fisier distribuit,
    iar `ATLAS-latest.yaml` functioneaza ca pointer versionat.

## Verificari executate

- `python -m compileall -q app_automotive.py modules TESTS` — PASS.
- `python -m pytest TESTS -q -W error` — **157 passed**.
- `streamlit.testing.v1.AppTest` — 18 tab-uri/sub-tab-uri, zero exceptii.
- resolver pip intr-un venv temporar cu system site packages — toate
  versiunile exacte din `requirements.txt` satisfacute; pandas 3.0.3 cere
  NumPy >=1.26 pentru Python 3.12, iar NumPy 1.26.4 satisface cerinta.
- `pip check` global raporteaza pachete terte fara legatura cu proiectul
  (`wifipumpkin3`, pachete `types-*`); nu reprezinta un conflict al
  `requirements.txt`, dar mediul global nu este complet curat.
- cautare statica: fara apeluri de retea in codul aplicatiei, fara secrete
  hardcodate detectate, fara fisiere ignorate ramase urmarite.
- `ruff` nu este instalat; nu se declara un lint PASS in lipsa uneltei.

## Surse primare reverificate

- OUG 155/2024, forma consolidata 06.07.2026:
  https://legislatie.just.ro/Public/DetaliiDocument/293121
- MITRE ATT&CK T1078/T1133/T1190/T1195/T1486/T1490/T1530:
  https://attack.mitre.org/techniques/T1078/
- MITRE ATLAS, distributie oficiala:
  https://github.com/mitre-atlas/atlas-data
- MITRE EMB3D TID-211/TID-311/TID-407:
  https://emb3d.mitre.org/threats/TID-211.html
- FIRST CVSS v3.1, tabelul severitatilor:
  https://www.first.org/cvss/v3-1/specification-document
- CAPEC 97/98/390:
  https://capec.mitre.org/data/definitions/98.html

## Criteriu de inchidere

Bucla tehnica este inchisa pentru JOB 1–8 la nivel POC:
`Audit → Refactor → compile → teste → smoke UI → reaudit semantic`.

JOB 9 poate fi declarat inchis numai dupa una dintre urmatoarele decizii:

1. se confirma oficial ca scope-ul final este **Roadmap + raport Markdown**;
2. se implementeaza si testeaza exportul **DOCX/PPTX** consemnat in planul
   anterior.

POC-ul nu trebuie prezentat ca CSMS operational, omologare R155 sau dovada de
conformitate NIS2; este un demonstrator academic de trasabilitate.
