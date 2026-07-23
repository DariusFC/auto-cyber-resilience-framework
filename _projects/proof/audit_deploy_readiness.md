# Audit de deploy — aplicația Streamlit Aumovio POC

Data: 2026-07-23
Entry point canonic: `app_automotive.py`

## Verificări

| Control | Rezultat |
|---|---|
| Compilare `app_automotive.py`, `modules/`, `TESTS/` | PASS |
| Suită integrală `pytest -W error` | **246/246 PASS** |
| Pornire server Streamlit real | PASS |
| HTTP `/` | **200 OK** |
| Health `/_stcore/health` | **ok** |
| Dependențe exacte instalate | 9/9 OK |
| Secrete hardcodate detectate | 0 |
| Apeluri internet în codul aplicației | 0 |
| Apel loopback Ollama `127.0.0.1` | PASS local, 9/9 teste |
| `git diff --check` | PASS |

Dependențe verificate: Streamlit 1.60.0, pandas 3.0.3, NumPy 1.26.4,
Plotly 6.9.0, pytest 9.1.1, python-docx 1.2.0, python-pptx 1.0.2 și
scikit-learn 1.9.0 și tensorflow-cpu 2.21.0.

## Incident de deploy Streamlit Cloud (2026-07-23)

Logul real de build a evidențiat două erori de configurare:

1. instanța folosea Python 3.14.6, unde `pandas==3.0.3` cere NumPy >=2.3.3,
   în conflict cu vechiul pin global `numpy==1.26.4`;
2. `tensorflow-cpu==2.21.0` nu are distribuție pentru Python 3.14.

Remediere în repository:

- pin NumPy condiționat de versiunea Python;
- instalare TensorFlow numai pe Python 3.10–3.13;
- degradare explicită și controlată a tabului Autoencoder dacă TensorFlow nu
  există, fără a prezenta o simulare drept rezultat real;
- instrucțiuni de deploy actualizate cu entry point `app_automotive.py` și
  Python 3.12.

Remediere necesară în interfața Streamlit Cloud:

- ștergerea instanței configurate cu Python 3.14;
- redeploy din `main`, entry point `app_automotive.py`, Python 3.12 din
  Advanced settings.

## Reguli de acuratețe aplicate

- Datele OSINT operaționale sunt etichetate sintetic.
- Scorurile și numărătorile sunt derivate, nu KPI-uri hardcodate.
- `UNMAPPED` este vizibil și nu este convertit într-o categorie convenabilă.
- ID-urile taxonomice noi sunt allowlisted.
- Scenariile nu afirmă că Aumovio este vulnerabilă sau compromisă.
- SQL injection, prompt injection și riscul post-quantum sunt separate.
- Testele unitare nu sunt prezentate ca teste de securitate ale produsului.

## Surse oficiale pentru threat model

- MITRE CAPEC-66: https://capec.mitre.org/data/definitions/66.html
- MITRE CWE-89: https://cwe.mitre.org/data/definitions/89.html
- MITRE ATLAS: https://github.com/mitre-atlas/atlas-data
- OWASP SQL Injection Prevention:
  https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- OWASP LLM Prompt Injection Prevention:
  https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html
- NIST Post-Quantum Cryptography:
  https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography
- NIST NCCoE Migration to PQC:
  https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc

## Blocaje înainte de deploy public

1. Snapshotul este dirty și conține fișiere untracked; nu este încă pe
   `origin/main`.
2. Deploymentul trebuie configurat cu `app_automotive.py`, nu cu draftul
   standalone `aumovio_streamlit_app.py`.
3. CSV-ul UAT este local/efemer; pentru colectare reală trebuie un storage
   aprobat, autentificare și reguli de retenție/confidențialitate.
4. POC-ul nu are autentificare sau autorizare și nu trebuie expus ca sistem
   de producție ori CSMS operațional.
5. Tabul IOC cu LLM necesită Ollama și modelul `llama3.2:1b` pe aceeași
   mașină. Un deployment Streamlit Cloud standard nu furnizează acest
   serviciu; funcția va raporta indisponibilitatea fără a inventa rezultate.
6. `tensorflow-cpu` mărește timpul și memoria de build; resursele platformei
   țintă trebuie validate înainte de a numi deploymentul cloud stabil.

## Verdict

**READY FOR CONTROLLED LOCAL POC DEPLOY AFTER COMMIT/PUSH.**

Deploymentul cloud este **CONDIȚIONAT** de resursele TensorFlow și de
înlocuirea/dezactivarea controlată a dependenței Ollama locale.

**NOT PRODUCTION-READY** și nu reprezintă omologare UN R155, certificare NIS2,
pentest sau evaluare a posturii reale Aumovio.
