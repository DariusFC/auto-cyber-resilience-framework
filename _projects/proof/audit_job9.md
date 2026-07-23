# Audit separat — JOB 9 (raport și export)

Data: 2026-07-23
Auditor curent: Codex, verificare locală independentă

## Scope

- `modules/export_job9.py` — stratul Streamlit și download-urile.
- `modules/export_report.py` — generare DOCX/PPTX OOXML reală.
- `TESTS/test_export_job9.py` și `TESTS/test_export_report.py`.

Roadmap-ul nu mai conține export și nu mai este considerat substitut pentru
JOB 9.

## Dovezi executabile

- Teste dedicate: **11/11 PASS**, cu warnings Python tratate ca erori.
- DOCX redeschis cu `python-docx`.
- PPTX redeschis cu `python-pptx`; conține cinci slide-uri, inclusiv threat
  model.
- MIME-urile corespund formatelor OOXML reale.
- Nu apare afirmația „toate testele de securitate au fost trecute”.
- Datele semafor/FAIR/NIS2 sunt preluate din modulele canonice.
- Valorile `N/A` nu mai primesc sufixul fals „EUR/an”.
- `use_container_width` depreciat a fost înlocuit cu `width="stretch"`.

## Threat model inclus

- SQL injection: CAPEC-66 și CWE-89, `VERIFIED`.
- Prompt injection direct: AML.T0051.000, `VERIFIED`.
- Prompt injection indirect: AML.T0051.001, `VERIFIED`.
- Lanț SQL injection → conținut stocat → agent: `INFERRED`, nu tehnică unică.
- Risc post-quantum/HNDL: strategic; fără ID MITRE sau R155 forțat.

## Verdict

**TECHNICAL PASS / RELEASE PENDING.**

Fișierele funcționează local, dar snapshotul final trebuie versionat și
publicat înainte ca JOB 9 să fie considerat livrat din repository. Auditul
transversal din 2026-07-22 este istoric și nu descrie această versiune.
