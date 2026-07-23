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
