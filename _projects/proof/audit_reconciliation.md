# Reconciliere audit — Opus / Orchestrator / Codex

**Data:** 2026-07-22  
**Obiect:** `audit_v1.md`, `audit_v2.md`, `audit_v3.md`, logurile
Orchestratorului și implementarea curentă.  
**Principiu:** un verdict este valabil numai pentru snapshot-ul și scopul pe
care le-a verificat.

## Verdict executiv

Codul curent este **CONFORM pentru POC-ul academic**, iar bucla tehnică
Audit → Refactor → Verificare este închisă. Afirmația veche că toate aspectele
erau deja conforme la 41/60 de teste a fost prematură: acele verificări erau
structurale și nu validau relațiile semantice. Remedierea reală apare în JOB 4
și este confirmată de validatorul semantic și de suita curentă.

Această concluzie nu transformă tabelul ilustrativ într-o mapare oficială
R155→ATM și nu înlocuiește accesul la full-text-ul ACM pentru citarea în teză.

## Contradicții și rezoluție

| Afirmații în conflict | Cauză | Rezoluție |
|---|---|---|
| Audit v1/Opus: ID-urile CAPEC/CWE sunt valide; auditul ulterior găsește trei relații greșite | Existența ID-urilor a fost confundată cu validitatea relației dintre ele | Verdictul semantic v1 este **supersedat**. CAPEC-98/CWE-451 și CAPEC-97/CWE-327 sunt allowlisted; CAPEC-390 nu publică un CWE. |
| Audit v2/Opus: `CONFORM`, dar JOB 4 cere remediere semantică | Audit v2 a verificat JOB 3 OSINT și doar neregresia structurală a `attack_mapping.py` | `CONFORM` rămâne valabil pentru scopul JOB 3, nu pentru semantica CAPEC/CWE/ATM. |
| Orchestrator: JOB 3 „complet”; ulterior recunoaște că allowlist-ul nu era impus și `T9999` trecea regexul | Criteriul inițial testa forma, nu apartenența la vocabular | Închiderea semantică se mută la JOB 4, unde allowlist-ul este executabil și testat negativ. |
| ATLAS „sursă primară” versus „doar surse secundare fiindcă UI-ul dă 404” | Sursa primară a fost definită greșit ca fiind exclusiv UI-ul web | `mitre-atlas/atlas-data` este distribuția oficială MITRE ATLAS; YAML-ul oficial este sursă primară machine-readable. Eșecul UI-ului nu o invalidează. |
| „JOB 4 fără nicio rezervă” versus rezervele ATM și ACM din audit v3 | Închiderea codului a fost amestecată cu închiderea bibliografică | JOB 4 este închis pentru cod/teste. Maparea R155→ATM rămâne analitică, iar full-text-ul ACM rămâne o sarcină academică. |
| 60/60, 86/86, 117/117 și 126/126 | Snapshot-uri succesive cu teste noi | Nu este eșec sau regresie: fiecare număr era 100% pentru suita din acel moment. Ultima rulare din acest audit este 126/126. |

## Dovezi actuale

- `python -m compileall -q app_automotive.py modules TESTS` → PASS.
- `python -m pytest -q` → **126 passed** la ultima rulare din acest audit.
- `attack_mapping.validate_attack_mappings()` → `[]`.
- `osint.validate_osint_feed_rules()` pe feed-ul curent → `[]`.
- `T9999`, `AML.T9999`, tacticile ATM nepermise și relațiile CAPEC-CWE
  `VERIFIED` din afara allowlist-ului sunt acoperite de teste negative.
- TID-311 este acum `Application Software`, corectând observația medie din
  audit v3.

## Clasificarea surselor

- **Primare:** paginile CAPEC/CWE/ATT&CK/EMB3D, distribuția oficială
  `mitre-atlas/atlas-data`, materialele publicate direct de Auto-ISAC.
- **Secundare:** articole care descriu sau interpretează aceste taxonomii.
- **Analitice:** alegerea proiectului de a asocia o categorie R155 cu o tactică
  ATM. Chiar când ambele elemente există oficial, relația nu devine automat
  una publicată de Auto-ISAC.

## Status final pe componente

| Componentă | Status |
|---|---|
| Build și teste | CLOSED — 126/126 la ultima rulare |
| Relații CAPEC-CWE publicate | CLOSED |
| Absența relației CAPEC-390/CWE | CLOSED și explicită |
| Allowlist MITRE/EMB3D | CLOSED |
| ATLAS Direct/Indirect | CLOSED, sursă primară machine-readable |
| Vocabular ATM | CLOSED ca vocabular |
| Potrivirea R155→ATM | ANALYTICAL, declarată ca atare |
| Articol ACM TOPS full-text | OPEN bibliografic, fără impact asupra build-ului |

**Verdict reconciliat:** `CODE CLOSED / ACADEMIC RESERVES DOCUMENTED`.
