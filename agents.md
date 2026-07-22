# agents.md — Agenți independenți

> Convenții folosite efectiv în JOB 1–9. Orice verdict trebuie susținut prin
> verificări locale reproductibile, nu doar prin raportul unui agent.

## Orchestrator
Sesiunea Claude Code curentă. Rol: management agenți, actualizare RUNBOOK/ACTIVE_LOG. Nu execută cod, nu scrie aplicația, nu face refactoring direct.

## Agenți independenți

- Working: implementează modificările.
- Audit: verifică read-only codul, sursele și criteriile de acceptare.
- Refactoring: remediază constatările confirmate și adaugă teste de regresie.

## Convenții de comunicare între agenți

Bucla minimă este `Audit → Working/Refactor → verificare independentă`. Numărul
de teste este o dovadă de regresie, nu un procent de corectitudine. Snapshot-ul,
scope-ul și sursele primare trebuie precizate în orice verdict.
