# help.md — Ghid rapid

> Ghid rapid pentru starea curentă a POC-ului.

## Fișiere cheie
- `CLAUDE.md` — context proiect, reguli core.
- `runbook.md` — stare curentă, decizii, structură.
- `logtaskcurrent.md` / `logtaskcurrent.txt` — jurnal task activ.
- `agents.md` — rol Orchestrator și agenți independenți.

## Directoare cheie
- `TOOLS/` — scripturi Python deterministe.
- `TESTS/` — teste unitare, semantice și smoke/UAT Streamlit.
- `_data/` — feed local sintetic; nu conține date OSINT live.
- `_tasks/in_work/`, `_tasks/done/` — flux de task-uri.
- `_doc/` — documentație.
- `_projects/plans/`, `_projects/proof/`, `_projects/results/` — livrabile de proiect.

## Stare proiect
Vezi `runbook.md`, `_projects/proof/audit_job8.md`,
`_projects/proof/audit_job9.md` și
`_projects/proof/audit_deploy_readiness.md`. JOB 8 și JOB 9 au module,
taburi și teste separate; JOB 9 generează DOCX/PPTX reale. Raportul
`audit_jobs_1_9.md` descrie snapshotul istoric anterior acestei separări.

## JOB 13 — Adversarial ML (Evasion Test) + notă arhitectură Cloud-Native

`modules/adversarial_eval.py` (tab „Adversarial ML (Evasion Test)”) rulează
EMPIRIC un test de evaziune pe modelul XGBoost real din
`modules/xgboost_scada.py` (JOB 12): ia o mostră de atac reală (is_attack=1)
corect detectată, perturbă manual `temperature`/`pressure` în limite fizice
plauzibile (percentila 5–95 a telemetriei normale sintetice, nu librăria
ART), și raportează REZULTATUL REAL `model.predict()`/`predict_proba()`
înainte vs. după perturbare. Rezultatul privește STRICT vectorul testat —
nu se extrapolează la întregul sistem SCADA/Aumovio sau la alte modele ML
din acest POC (Isolation Forest, Random Forest malware, Autoencoder).

### Notă de arhitectură Cloud-Native (conceptuală — NU infrastructură live)

**Important**: diagrama de mai jos este strict o notă de discuție de
arhitectură pentru teză (disertație Securitate Cibernetică), gândită ca
extensie conceptuală a acestui POC academic către un deploy cloud-native
ipotetic. NU reprezintă infrastructură implementată sau live — acest
proiect rămâne un POC Streamlit local, fără componente cloud reale, fără
apeluri externe (singura excepție documentată separat fiind Ollama local,
loopback `127.0.0.1`, în JOB 11/12).

```mermaid
flowchart LR
    A[API Gateway] --> B[LLM Firewall]
    B --> C[Model: XGBoost / Autoencoder]
    C --> D[TEE Encryption]
    D --> E[Logging centralizat]
```

- **API Gateway** — punct unic de intrare ipotetic pentru cereri de
  inferență (autentificare, rate-limiting) — conceptual, neimplementat.
- **LLM Firewall** — strat ipotetic de filtrare a prompt-urilor/răspunsurilor
  LLM (ex. prompt injection, exfiltrare de date) — conceptual, neimplementat.
- **Model (XGBoost/Autoencoder)** — modelele ML reale deja antrenate în
  acest POC (`modules/xgboost_scada.py`, `modules/autoencoder_ids.py`),
  discutate aici doar ca țintă ipotetică a unui deploy cloud, nu ca
  arhitectură de servire reorganizată.
- **TEE Encryption** — noțiune ipotetică de Trusted Execution Environment
  pentru protecția modelului/datelor în memorie la inferență — conceptual,
  neimplementat, menționat doar pentru discuția de arhitectură.
- **Logging centralizat** — agregare ipotetică de log-uri de securitate
  dintr-un deploy multi-componentă — conceptual, neimplementat (acest POC
  nu are un sistem de logging centralizat real).
