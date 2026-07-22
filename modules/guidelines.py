"""
modules/guidelines.py

Ghiduri cross-departament & pentru dezvoltatori (Job 7, sesiunea 13).

Context (vezi runbook.md, Sesiunea 13 - JOB 7): utilizatorul a intrebat daca
acest tab mai are sens dat fiind ca tab-ul "Dashboard Risc & Alerte" (JOB 6,
modules/risk_dashboard.py) contine deja un expander scurt "Ghid rapid pentru
management (Financiar / HR / CIO)". Orchestrator a clarificat: JOB 7 ramane
relevant DOAR ca o sectiune dedicata, mai ampla si complementara - nu o
repetitie a acelui expander - plus doua audiente noi neacoperite in JOB 6:
dezvoltatori (DevSecOps) si juridic/compliance (R155/NIS2).

Continut static, educational, ilustrativ pentru un POC academic. Fara date
"operationale" noi (fara cifre de risc/CVE inventate separat) si fara
apeluri de retea. Orice fapt despre NIS2 (termene, profil de entitate) este
CITAT din modules/nis2.py (sursa canonica), nu retipografiat separat, pentru
a evita contradictii intre module.

Utilizatorul a furnizat un draft de cod pentru exemplul DevSecOps
(`verify_firmware_package` / `cryptographic_sha256_verify`). Draft-ul a fost
CORECTAT tehnic (regula "Nu minti"): un hash SHA-256 simplu NU autentifica
nimic - oricine poate recalcula hash-ul unui fisier modificat si il poate
insoti de o "semnatura" falsa daca nu exista o verificare criptografica cu
cheia publica a producatorului. Exemplul de mai jos foloseste conceptul
corect de verificare a semnaturii digitale (RSA/ECDSA), nu doar un hash.
"""

from modules import nis2, r155

# --- Ghid Devs: exemplu de cod ilustrativ (pseudocod, NU ruleaza real) ------
#
# Corectie fata de draft-ul original (care numea gresit un simplu compare de
# hash SHA-256 drept "verificare criptografica"): un hash singur NU e o
# semnatura - nu dovedeste cine a produs fisierul, doar ca fisierul nu s-a
# schimbat FATA DE ACEL HASH. Un atacator de supply-chain poate modifica
# pachetul de firmware SI recalcula un hash SHA-256 nou care sa "corespunda"
# fisierului modificat. Ce previne atacul este o SEMNATURA DIGITALA
# (ex. RSA/ECDSA) aplicata de producator pe hash, verificata la runtime cu
# cheia PUBLICA a producatorului (nu recalculata local din pachet).

DEVSECOPS_FIRMWARE_CODE_EXAMPLE = '''
# Pseudocod ilustrativ (nu este o implementare reala/executabila) -
# demonstreaza conceptul corect: verificarea unei SEMNATURI DIGITALE,
# nu doar a unui hash.
#
# GRESIT (nu folositi): a compara doar sha256(pachet) cu o valoare stocata
# nu autentifica nimic - orice atacator care modifica pachetul poate
# recalcula acelasi tip de hash pentru versiunea modificata.

def verify_firmware_signature(package_binary, signature, producer_public_key):
    """
    Verifica O SEMNATURA DIGITALA (ex. RSA-PSS sau ECDSA) aplicata de
    producator pe firmware, folosind cheia PUBLICA a producatorului.
    Un hash simplu (ex. SHA-256) NU este suficient: hash-ul dovedeste doar
    integritatea fata de o valoare, nu AUTENTICITATEA sursei. Fara acest pas
    de verificare a semnaturii cu cheia publica, un atacator de tip
    supply-chain poate distribui un pachet modificat insotit de propriul
    "hash valid" pentru pachetul modificat.
    """
    if not cryptographic_signature_verify(package_binary, signature, producer_public_key):
        raise SecurityException(
            "Semnatura digitala invalida! Pachetul nu poate fi atribuit "
            "producatorului de incredere - posibil atac de tip Supply Chain."
        )
    return True
'''.strip()


def render_guidelines_tab() -> None:
    """Render Streamlit pentru tab-ul 'Ghiduri Cross-Departament' (Job 7)."""
    import streamlit as st

    st.subheader("Ghiduri Cross-Departament & Dezvoltatori (Job 7)")
    st.caption(
        "Sectiune complementara tab-ului 'Dashboard Risc & Alerte' (Job 6): "
        "acolo gasiti un rezumat scurt pentru management legat de datele live "
        "din feed-ul OSINT curent; aici gasiti explicatii mai ample, pe "
        "3 audiente distincte, independente de datele live."
    )

    tab_mgmt, tab_devs, tab_legal = st.tabs([
        "Management & Non-Tehnic",
        "Ghid Dezvoltatori (DevSecOps)",
        "Juridic & Compliance (NIS2 / R155)",
    ])

    with tab_mgmt:
        _render_management_tab()

    with tab_devs:
        _render_devs_tab()

    with tab_legal:
        _render_legal_tab()


def _render_management_tab() -> None:
    import streamlit as st

    st.markdown("### Ce inseamna riscul cibernetic auto pentru business")
    st.markdown(
        "Aceasta sectiune priveste riscul cibernetic dintr-un unghi diferit "
        "fata de rezumatul din tab-ul 'Dashboard Risc & Alerte' (care e "
        "legat direct de alertele curente din feed-ul OSINT): aici accentul "
        "e pe **de ce** conteaza aceste categorii de risc pentru organizatie "
        "pe termen mediu/lung, nu pe alertele punctuale de azi."
    )

    st.markdown("#### Impact financiar si economic (perspectiva CFO)")
    st.markdown(
        "- **Cost direct de incident**: oprire de productie (linii asamblare "
        "dependente de sisteme conectate), costuri de recuperare/remediere, "
        "eventuale penalitati contractuale fata de OEM/parteneri.\n"
        "- **Cost de conformitate**: neconformitatea cu UN R155 (conditie de "
        "omologare vehicul - fara CSMS certificat, un tip de vehicul poate "
        "pierde omologarea) sau cu NIS2 (sanctiuni administrative posibile "
        "in transpunerea nationala) are impact economic distinct de costul "
        "unui incident propriu-zis.\n"
        "- **Cost reputational si de asigurare**: prime de asigurare "
        "cibernetica si incredere OEM/client, greu de cuantificat exact dar "
        "documentat calitativ in tab-urile Open FAIR / Cuantificare Simpla.\n"
        "- Pentru cifre concrete de expunere (EUR/an) legate de scenarii "
        "specifice, consultati tab-urile 'Open FAIR' si 'Cuantificare "
        "Simpla' — aceasta sectiune ramane deliberat calitativa, fara sa "
        "reintroduca cifre separate care ar putea intra in contradictie cu "
        "acele calcule."
    )

    st.markdown("#### Rolul HR si al managementului de resurse umane")
    st.markdown(
        "- **Recrutare si clauze contractuale**: pentru rolurile cu acces la "
        "cod sursa/firmware sau la infrastructura critica, clauze explicite "
        "de confidentialitate si verificari corespunzatoare inainte de "
        "angajare.\n"
        "- **Formare acreditata pentru conducere**: OUG 155/2024 cere ca "
        "membrii organelor de conducere sa urmeze cursuri acreditate de "
        "securitate cibernetica (vezi obligatia NIS2-02); textul citat nu "
        "stabileste aici o frecventa anuala. "
        "HR poate sprijini operational planificarea si urmarirea acestor "
        "instruiri; responsabilitatea concreta trebuie atribuita si aprobata "
        "prin guvernanta interna, nu presupusa de acest POC.\n"
        "- **Cultura de raportare fara blam ('no-blame')**: categoria de risc "
        "R155-C4 (actiuni umane neintentionate - vezi tab-ul 'Taxonomie "
        "R155') presupune ca angajatii raporteaza rapid o greseala/click "
        "suspect, fara teama de sanctiune disproportionata - o cultura "
        "punitiva creste, nu reduce, timpul de detectie a incidentelor.\n"
        "- **Managementul plecarilor din organizatie (offboarding)**: "
        "revocarea la timp a accesului (VPN, chei, credentiale) pentru "
        "personalul care paraseste compania este o masura organizatorica, nu "
        "doar tehnica."
    )

    st.markdown("#### Guvernanta si responsabilitate la nivel de conducere")
    st.markdown(
        "Conform NIS2 (vezi tab-ul 'Conformitate NIS2', obligatia NIS2-02), "
        "organele de conducere aproba si supravegheaza masurile de "
        "management al riscului cibernetic si raspund pentru conformitate — "
        "aceasta nu este doar o responsabilitate delegata departamentului "
        "IT/CISO."
    )


def _render_devs_tab() -> None:
    import streamlit as st

    st.markdown("### Bune practici DevSecOps pentru echipele de dezvoltare")
    st.markdown(
        "- **Validare stricta a input-ului**: orice date primite de la un "
        "sistem extern (senzori, mesaje V2X, porturi de diagnoza OBD, API-uri "
        "de flota) trebuie tratate ca nesigure pana la validare explicita — "
        "vezi categoriile R155-C2 (canale de comunicatie) si R155-C5 "
        "(conectivitate externa) in tab-ul 'Taxonomie R155'.\n"
        "- **Managementul dependentelor si al vulnerabilitatilor (CVE)**: "
        "inventar actualizat al bibliotecilor/componentelor terte (SBOM), "
        "scanare periodica pentru CVE-uri cunoscute si un proces documentat "
        "de patch management — corespunde obligatiei NIS2-07 (vezi tab-ul "
        "'Conformitate NIS2').\n"
        "- **Secret management**: chei criptografice, token-uri API si "
        "credentiale NU se stocheaza in codul sursa sau in fisiere de "
        "configurare needitate (plaintext); folositi un vault/HSM dedicat si "
        "rotatie periodica a secretelor.\n"
        "- **Securitatea lantului de aprovizionare software**: verificati "
        "provenienta si integritatea PLUS autenticitatea oricarui pachet "
        "extern (biblioteca, imagine container, update firmware) inainte de "
        "integrare — corespunde obligatiei NIS2-06 (vezi tab-ul "
        "'Conformitate NIS2') si categoriei R155-C3 (proceduri de update)."
    )

    st.markdown("#### Exemplu ilustrativ: verificarea firmware-ului la update OTA")
    st.warning(
        "Corectie fata de un draft anterior primit de la utilizator: un hash "
        "SHA-256 simplu NU autentifica firmware-ul. Un atacator care "
        "modifica pachetul poate recalcula un hash SHA-256 nou pentru "
        "versiunea modificata - hash-ul singur dovedeste doar ca fisierul "
        "corespunde ACELUI hash, nu ca provine de la producatorul de "
        "incredere. Este necesara o SEMNATURA DIGITALA (RSA/ECDSA) aplicata "
        "de producator si verificata cu cheia PUBLICA a producatorului."
    )
    st.code(DEVSECOPS_FIRMWARE_CODE_EXAMPLE, language="python")
    st.caption(
        "Pseudocod ilustrativ (nu este o implementare executabila reala) - "
        "scopul este sa arate conceptul corect (verificare de semnatura "
        "digitala), nu o biblioteca criptografica anume."
    )


def _render_legal_tab() -> None:
    import streamlit as st

    st.markdown("### Aliniere UN R155 (CSMS) si NIS2 — perspectiva juridic/compliance")
    st.markdown(
        "UN R155 impune producatorilor de vehicule sa detina un **CSMS** "
        "(Cybersecurity Management System) certificat drept conditie "
        "pentru omologarea de tip a vehiculului — fara CSMS valid, un tip "
        "de vehicul poate pierde dreptul de omologare/comercializare in "
        "jurisdictiile care aplica R155. Taxonomia completa a celor 7 "
        "categorii de amenintari folosita in acest CSMS ilustrativ este "
        "detaliata in tab-ul 'Taxonomie R155' (modules/r155.py)."
    )

    st.markdown(f"**Profil entitate evaluat pentru NIS2 (sursa: modules/nis2.py):** "
                f"{nis2.PROFIL_ENTITATE} — {nis2.PROFIL_SECTOR}")
    st.caption(nis2.PROFIL_DISCLAIMER)

    st.markdown(
        "NIS2 (transpusa in Romania prin OUG 155/2024) introduce obligatii "
        "de raportare a incidentelor semnificative in trei etape, cu "
        "termene stricte. Pentru a evita orice contradictie intre acest tab "
        "si taxonomia canonica, termenele de mai jos sunt CITATE direct din "
        "obligatiile deja definite in `modules/nis2.py` (nu retipografiate "
        "separat):"
    )

    obligatii_termene = {ob.id: ob for ob in nis2.NIS2_OBLIGATIONS}
    for oid in ("NIS2-03", "NIS2-04", "NIS2-05"):
        ob = obligatii_termene[oid]
        st.markdown(f"- **{ob.id} — {ob.titlu}**: {ob.termen_indicativ}. {ob.descriere}")

    st.markdown(
        "Pentru lista completa a celor 10 obligatii NIS2 (inclusiv termenele "
        "de mai sus si legatura fiecareia cu categoriile R155), consultati "
        "tab-ul 'Conformitate NIS2', care afiseaza direct continutul din "
        "`modules/nis2.py` (aceeasi sursa folosita aici)."
    )

    st.markdown("#### De ce conteaza corelarea R155 <-> NIS2 pentru compliance")
    st.markdown(
        "Cele doua cadre acopera audiente si scopuri diferite - R155 este o "
        "conditie tehnica de omologare a produsului (vehiculul), NIS2 este o "
        "obligatie de guvernanta si raportare la nivel de organizatie - dar "
        "se suprapun partial (ex. securitatea lantului de aprovizionare, "
        "managementul vulnerabilitatilor). Legatura explicita dintre "
        "fiecare obligatie NIS2 si categoriile R155 asociate este deja "
        "documentata in campul `categorii_r155_asociate` din "
        "`modules/nis2.py` si vizibila in tab-ul 'Conformitate NIS2'; acest "
        "tab NU reintroduce o mapare separata, ca sa evite doua surse de "
        "adevar divergente."
    )
