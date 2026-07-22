# Audit v3 — Re-audit SEMANTIC JOB 4 (attack_mapping + EMB3D/ATLAS OSINT)

**Proiect:** Aumovio Cyber Resilience Framework (POC academic, disertatie Securitate Cibernetica, ULBS)
**Agent:** AUDIT (independent de Working)
**Data:** 2026-07-22
**Auditor:** Claude Opus 4.8, rol Audit
**Obiect auditat:** Corectiile semantice din Sesiunea 9 — JOB 4, aplicate de Working dupa auditul extern "AI Audit Refactory":
`modules/attack_mapping.py`, `modules/osint.py`, `_data/osint_feed.json`,
`TESTS/test_attack_mapping.py`, `TESTS/test_osint.py`.

> Spre deosebire de `audit_v2.md` (care declara EXPLICIT ca NU re-auditeaza semantic `attack_mapping.py`, doar neregresie), acest audit face **verificare semantica reala pe surse oficiale** (capec.mitre.org, emb3d.mitre.org) + rulare empirica a validatoarelor, NU doar compilare/teste.

---

## 1. Metoda

- Citire integrala a codului `attack_mapping.py` (314 linii) si `osint.py` (563 linii), a datelor `osint_feed.json` (11 inreg.), a ambelor fisiere de test.
- Rulare efectiva: `py_compile`, `pytest TESTS/ -v`, si scripturi Python ad-hoc care exercita direct validatoarele (nu presupuneri din comentarii).
- Verificare semantica pe surse primare via WebFetch/WebSearch: paginile CAPEC-98/390/97, paginile EMB3D TID-211/311/407, corespondenta ATLAS Direct/Indirect, si lista de tactici Auto-ISAC ATM.

---

## 2. Tabel de verificari

| # | Element verificat | Sursa oficiala | Ce spune sursa | Ce reflecta codul | Verdict |
|---|---|---|---|---|---|
| 1 | CAPEC-98 → CWE-451 | capec.mitre.org/data/definitions/98.html | "Phishing"; singura Related Weakness = **CWE-451** (UI Misrepresentation of Critical Information) | `CAPEC-98 → CWE-451`, status VERIFIED, allowlist | **CONFIRMAT** |
| 2 | CAPEC-390 fara CWE | capec.mitre.org/data/definitions/390.html | "Bypassing Physical Security"; pagina declara explicit "no mapping between the two corpuses at this time" — **niciun CWE** | `cwe = NU_SE_APLICA`, status UNVERIFIED, nota explicita | **CONFIRMAT** |
| 3 | CAPEC-97 lista CWE | capec.mitre.org/data/definitions/97.html | "Cryptanalysis"; Related Weaknesses = **327, 1204, 1240, 1241, 1279**. CWE-320 **NU** e in lista | `CAPEC-97 → CWE-327` (in lista); CWE-320 eliminat | **CONFIRMAT** |
| 4 | EMB3D TID-211 | emb3d.mitre.org/threats/TID-211.html | "Device Allows Unauthenticated Firmware Installation" — categorie **System Software** | Titlu + categorie "System Software" — identic | **CONFIRMAT** |
| 5 | EMB3D TID-311 | emb3d.mitre.org/threats/TID-311.html | "Default Credentials" — categorie **APPLICATION SOFTWARE** (verbatim din pagina) | Titlu corect, dar categorie declarata **"System Software"** | **PARTIAL** (titlu OK, categorie GRESITA) |
| 6 | EMB3D TID-407 | emb3d.mitre.org/threats/TID-407.html | "Missing Message Replay Protection" — categorie **Networking** | Titlu + categorie "Networking" — identic | **CONFIRMAT** |
| 7 | IVS-Gateway-ECU fara TID | `_data/osint_feed.json` | — | CVE-001 (IVS-Gateway-ECU): cheia `embedded_technique_id` **absenta** (verificat empiric) | **CONFIRMAT** (nu s-a inventat TID) |
| 8 | ATLAS AML.T0051.000 = Direct | distribuția oficială `mitre-atlas/atlas-data`, `dist/ATLAS-latest.yaml` | AML.T0051.000 = "Direct", .001 = "Indirect" (subtehnici ale LLM Prompt Injection; există și .002 "Triggered") | CVE-010 (prompt injection DIRECT) → `.000`; CVE-011 (INDIRECT) → `.001` | **CONFIRMAT** (sursă primară machine-readable) |
| 9 | ATM 13 tactici | blockharbor.io (secundar, convergent cu WP Auto-ISAC feb.2025) | Lista celor 13 tactici include **Manipulate Environment** (prima) si **Affect Vehicle Function** (ultima) — identic cu allowlist-ul din cod | `ATM_TACTICI_PERMISE` = exact aceleasi 13 denumiri | **CONFIRMAT nume / INCERT scop** |
| 10 | Allowlist MITRE impus | rulare empirica `osint.py` | — | `T9999` (format valid) → RESPINS: "neverificat/neaprobat ... nu este o cheie in MITRE_TECHNIQUES_VERIFICATE"; `TID-999` → RESPINS analog; `T1190` → acceptat | **CONFIRMAT empiric** |
| 11 | Regresie generala | `py_compile` + `pytest` | — | COMPILE_OK; **86 passed** (0.38s); validatorul semantic `validate_attack_mappings()` → `[]` | **CONFIRMAT** |

---

## 3. Verificari empirice rulate (dovezi, nu presupuneri)

```text
py_compile app_automotive.py modules/*.py TESTS/*.py   -> COMPILE_OK
pytest TESTS/ -v                                        -> 86 passed in 0.38s
```

Enforcement allowlist (rulat direct pe `validate_osint_feed_rules`):
```text
technique_id 'T9999'          -> ["... 'T9999' (nu este o cheie in MITRE_TECHNIQUES_VERIFICATE ...)"]
technique_id 'T1190'          -> []            (aprobat)
embedded_technique_id 'TID-999' -> ["... 'TID-999' (nu este o cheie in EMB3D_TID_VERIFICATE ...)"]
IVS-Gateway-ECU: cheie embedded_technique_id prezenta? -> False
attack_mapping.validate_attack_mappings()             -> []   (fara erori)
```

Concluzie empirica: allowlist-ul MITRE (item 5 din audit extern) este **efectiv impus prin cod**, nu doar documentat. Un ID cu format sintactic valid dar neaprobat este respins la validare — verificat de mine, nu preluat din comentarii. Simetric si pentru EMB3D.

---

## 4. Testele acopera continut semantic (nu doar prezenta campurilor)?

**DA, in mare parte.** `test_attack_mapping.py` verifica valori concrete: `CWE-451 in m.cwe` si `CWE-200 not in m.cwe` (C4), `m.cwe == NU_SE_APLICA` (C5), apartenenta la setul oficial {327,1204,1240,1241,1279} + absenta CWE-320 (C7), absenta literalului "Manipulation" in tot tabelul, si egalitatea stricta `C2=="Manipulate Environment"`, `C6=="Affect Vehicle Function"`. `test_osint.py` verifica empiric respingerea `T9999`/`AML.T9999`/`TID-999`, folosirea `AML.T0051.000` la CVE-010 si `.001` la CVE-011, si maparea TID pe cele 3 CVE relevante. Sunt teste de **continut**, nu doar de schema.

**Limita:** testele codifica valorile "oficiale" ca fixture hard-codate in fisierul de test (ex. setul CWE al CAPEC-97). Ele confirma ca *codul e coerent cu ce a stabilit coordonatorul*, dar NU re-verifica sursa online — corectitudinea fata de MITRE ramane garantata de acest audit (sectiunea 2), nu de suita de teste. Acceptabil pentru un POC, de consemnat pentru teza.

---

## 5. Observatii cu severitate

| # | Severitate | Observatie | Referinta |
|---|---|---|---|
| OBS-1 | **MEDIE** | **TID-311 categorie gresita.** Codul declara `"categorie": "System Software"` pentru TID-311, iar docstring-ul (linia 54) afirma ca pagina a fost "citata verbatim". Pagina oficiala emb3d.mitre.org/threats/TID-311.html listeaza TID-311 "Default Credentials" sub categoria **APPLICATION SOFTWARE**, nu System Software. Titlul e corect; categoria e factual gresita si contrazice pretentia de verificare verbatim. Impact tehnic zero (campul `categorie` e metadata, NU e folosit in validare — doar `EMB3D_TID_VERIFICATE` keys conteaza), dar e o inexactitate reala intr-un camp declarat verificat direct. | `modules/osint.py:112-115` |
| OBS-2 | **SCAZUTA** | **Scopul tacticilor ATM C2/C6 — neconfirmat la sursa primara.** Cele 13 *denumiri* de tactici ATM sunt confirmate (blockharbor, convergent cu WP-ul Auto-ISAC feb.2025), deci "Manipulate Environment" si "Affect Vehicle Function" exista cu adevarat. DAR sursa primara (atm.automotiveisac.com) e JS-randata si mi-a returnat doar antetul "ATM" — nu am putut extrage *descrierea/scopul* exact al celor 2 tactici, nici confirma ID-ul "ATM-TA0001". Afirmatia din cod ca "Manipulate Environment" acopera spoofing GPS/V2X (C2) si ca "Affect Vehicle Function" = "Impact" adaptat (C6) ramane o **corelare analitica plauzibila, NU o mapare oficiala publicata**. Increderea "Mediu" declarata de Working este onesta si corecta. Nu se poate ridica la "confirmat semantic". | `modules/attack_mapping.py:141-157, 204-220` |
| OBS-3 | **SCAZUTA** | **Fit semantic TID-311 ↔ OBD.** TID-311 "Default Credentials" e folosit pentru Diagnostic-OBD-Port ca "slabiciune de autentificare". "Default Credentials" e o subclasa specifica (credentiale implicite nemodificate), nu orice slabiciune de autentificare la OBD. Fit rezonabil dar nu perfect; defensabil intr-un POC ilustrativ. | `modules/osint.py:262-265` |
| OBS-4 | **INFORMATIVA** | Parintele `AML.T0051` ramane in `MITRE_TECHNIQUES_VERIFICATE` desi nu mai e folosit in feed (feed-ul foloseste `.000`/`.001`). Corect (allowlist, nu obligatie de folosire). Exista si subtehnica `.002` "Triggered" in ATLAS, neinclusa — corect, nefolosita. | `modules/osint.py:98` |

**Abateri blocante: NICIUNA.** Toate cele 6 probleme semnalate de auditul extern sunt remediate real si verificate la sursa: (1) CAPEC-98/CWE-451, (2) CAPEC-390/NU_SE_APLICA, (3) CAPEC-97/CWE-327 — toate 3 confirmate pe capec.mitre.org; (4) "Manipulation" eliminat, inlocuit cu tactici ATM reale; (5) allowlist MITRE impus empiric; (6) AML.T0051.000 vs .001 corect Direct/Indirect.

---

## 6. Rezerve de citare (obligatoriu pentru teza)

1. **Tacticile ATM (C2/C6)** — corelare analitica, confirmata doar la nivel de *denumire* prin sursa secundara. Scopul exact al tacticilor si maparea R155→ATM NU sunt publicate oficial de Auto-ISAC in forma reproductibila accesibila. De reconfirmat pe atm.automotiveisac.com (UI oficial) inainte de citare.
2. **ATLAS AML.T0051.000/.001** — confirmate în distribuția oficială machine-readable `mitre-atlas/atlas-data`. Faptul că UI-ul `atlas.mitre.org` nu a fost randat de auditor nu invalidează distribuția primară; pentru reproducibilitate se citează versiunea/release-ul YAML utilizat.
3. **EMB3D TID-311** — corectati categoria in cod la "Application Software" inainte de citare (vezi OBS-1).
4. Toate ID-urile MITRE/CAPEC/CWE raman de recontrolat manual la sursa la finalizarea lucrarii; acest audit confirma coincidenta cod↔sursa la data de azi, nu invarianta lor in timp.

---

## 7. Verdict final

**CONFORM cu 1 observatie de severitate MEDIE (necorectiva pentru functionare) + 3 observatii de severitate scazuta/informativa.**

Corectiile semantice JOB 4 sunt **reale, nu cosmetice**: cele 3 perechi CAPEC↔CWE sunt acum corecte fata de capec.mitre.org, tactica ATM inexistenta a fost eliminata, allowlist-ul MITRE/EMB3D este efectiv impus (verificat empiric), subtehnica ATLAS Direct e folosita corect, iar niciun TID nu a fost inventat (IVS-Gateway-ECU corect fara TID). Testele verifica continut semantic, nu doar schema.

**Poate fi JOB 4 declarat complet semantic?**
- Pentru componenta **CAPEC/CWE** (item 1-3): **DA, complet confirmat la sursa primara.**
- Pentru componenta **allowlist + ATLAS + EMB3D structural** (item 5-8): **DA**, cu corectia minora a categoriei TID-311 (OBS-1).
- Pentru componenta **tactici ATM** (item 4): **DA ca vocabular, NU integral ca scop semantic** — ramane o corelare analitica onesta (incredere "Mediu"), nu o mapare oficiala verificata. Aceasta era deja declarata transparent de Working si nu constituie o supra-afirmare.

Recomandare: JOB 4 se poate inchide ca **semantic verificat**, cu conditia unei corectii de o linie la OBS-1 (categoria TID-311) si pastrarea explicita a rezervei ATM in teza.

---

*Audit realizat fara commit git, fara pornirea Streamlit, fara modificarea vreunui fisier in afara acestui raport. `runbook.md`/`logtaskcurrent.*`/`CLAUDE.md`/`agents.md`/`help.md` neatinse.*
