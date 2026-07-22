---
name: aumovio-mitre-verification
description: Verifică orice identificator tehnic real (CVE, CAPEC, CWE, MITRE ATT&CK/ATLAS/EMB3D, Auto-ISAC ATM) la sursă oficială înainte de a-l folosi în codul sau documentația proiectului Aumovio Cyber Resilience Framework. Folosește-o de fiecare dată când un job sau un audit introduce/modifică un ID tehnic taxonomic.
---

# Verificare identificatori taxonomici reali (Nu inventa)

Acest proiect (Aumovio Cyber Resilience Framework, POC academic) mapează
vulnerabilități pe taxonomii publice reale: UN R155 Annex 5, NIS2/OUG 155-2024,
Open FAIR, MITRE ATT&CK (Enterprise + ICS), MITRE ATLAS, MITRE EMB3D, CAPEC/CWE,
Auto-ISAC ATM. Regula de proiect „Nu inventa" e strictă: orice ID din aceste
taxonomii trebuie verificat la sursă înainte de a fi folosit — nu presupus din
memorie, nu "sună plauzibil".

## De ce există acest skill

Trei incidente reale din acest proiect au demonstrat costul verificării omise:
- Un audit extern a găsit 3 perechi CAPEC↔CWE inventate/greșite în cod
  (CAPEC-98↔CWE-200 vs oficial CWE-451; CAPEC-390↔CWE-306 vs oficial zero
  mapare; CAPEC-97↔CWE-320 vs oficial CWE-327/1204/1240/1241/1279).
- O tactică ATM ("Manipulation") folosită în cod nu era o denumire oficială.
- Un câmp EMB3D (`categorie` pentru TID-311) a fost etichetat greșit
  ("System Software" în loc de "Application Software" oficial), deși codul
  pretindea citare verbatim.

Toate au fost prinse ulterior prin verificare la sursă — mai eficient e să
verifici ÎNAINTE de a scrie codul, nu după.

## Procedură

1. **Identifică sursa oficială a taxonomiei:**
   - MITRE ATT&CK (Enterprise/ICS): `https://attack.mitre.org/techniques/<ID>/`
   - MITRE ATLAS: `https://atlas.mitre.org/` — de regulă randat JS, WebFetch
     direct pe pagina de tehnică dă adesea 404. **Sursă primară funcțională
     alternativă (verificată, folosește-o întâi):**
     `https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml`
     — distribuția oficială machine-readable a MITRE ATLAS, fetch-abilă direct,
     conține toate tehnicile/subtehnicile/tacticile. Doar dacă asta eșuează,
     recurge la WebSearch cu `"<ID>" atlas.mitre.org` și convergență pe surse
     secundare (ex. startupdefense.io, opencre.org).
   - MITRE EMB3D: `https://emb3d.mitre.org/threats/<TID>/` — la fel, adesea
     JS-randat; folosește WebSearch cu `EMB3D "<TID>" mitre.org` pentru
     titlu/categorie/descriere verbatim din rezultate.
   - CAPEC: `https://capec.mitre.org/data/definitions/<ID>.html` — de regulă
     fetch-abil direct, conține secțiunea "Related Weaknesses" cu CWE-urile
     oficiale (poate fi listă goală — nu inventa una dacă e goală).
   - CWE: `https://cwe.mitre.org/data/definitions/<ID>.html`
   - Auto-ISAC ATM: `https://atm.automotiveisac.com/` — JS-randat, WebFetch
     direct nu funcționează de regulă; folosește whitepaper-ul oficial (PDF,
     poate fi corupt/binar la WebFetch) și surse secundare convergente
     (ex. blockharbor.io) pentru denumirile de tactici.

2. **Distinge verificare primară de verificare secundară** și marchează
   explicit în cod/documentație care e care:
   - Primară = fetch reușit direct pe domeniul oficial, conținut confirmat.
   - Secundară = confirmat doar prin WebSearch/surse terțe convergente, sursa
     oficială nefiind accesibilă direct (frecvent cu ATLAS/EMB3D/ATM, JS-randate).
   - NU prezenta o verificare secundară drept primară — dacă un log sau un
     raport o face, corectează explicit (vezi istoricul proiectului: un log
     extern a afirmat greșit "confirmare primară" pentru un ID ATLAS).

3. **Dacă nu poți verifica un ID din nicio sursă:** nu-l folosi. Marchează
   câmpul ca `null`/neverificat, documentează explicit de ce (pagină
   inaccesibilă, ID inexistent, etc.) — nu completa cu un ID "similar" sau
   "plauzibil".

4. **Impune verificarea prin cod, nu doar prin comentariu.** O listă de
   ID-uri verificate (ex. `MITRE_TECHNIQUES_VERIFICATE`, `EMB3D_TID_VERIFICATE`
   în `modules/osint.py`) trebuie impusă efectiv de un validator (regex +
   apartenență la listă), nu doar documentată într-un docstring — altfel un
   ID neaprobat dar cu format valid (ex. `T9999`) trece nedetectat.

5. **Testează empiric, nu presupune.** Rulează validatorul cu un input
   deliberat invalid/neaprobat și confirmă că respinge — nu te baza pe citirea
   codului sau pe raportul altui agent.

## Cine aplică acest skill

Orice agent (Working sau Audit) care adaugă/modifică un identificator din
taxonomiile de mai sus. Orchestrator verifică ÎNAINTE de a delega (pentru a
da agentului fapte corecte de la care să pornească) ȘI independent, DUPĂ ce
agentul raportează finalizarea (pentru a nu lua de bun raportul).
