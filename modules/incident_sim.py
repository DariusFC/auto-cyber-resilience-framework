"""
modules/incident_sim.py

Simulare de incidente folosita de JOB 8.

Simulare ILUSTRATIVA, la cerere (doua butoane), a doua tipuri de incidente:
Ransomware (T1486) si Anomalie pe magistrala CAN (CVE-2026-AUMO-003).

Regula "Nu inventa": suma EUR afisata pentru scenariul ransomware NU este
hardcodata separat aici — este preluata prin apel direct la
modules.risk_dashboard.leaga_impact_fair("T1486"), care la randul ei
foloseste presetarile deja calculate in modules.simple_fair (derivate din
modules/scenarios.py). Astfel valoarea afisata in acest tab coincide,
intotdeauna, cu cea din tab-ul "Dashboard Risc & Alerte" — nu pot diverge,
pentru ca provin din acelasi apel de functie.

Pentru anomalia CAN Bus: in modules/osint.py (CVE-2026-AUMO-003),
technique_id este explicit None — niciunul dintre ID-urile MITRE ATT&CK
verificate nu descrie specific injectarea de mesaje pe o magistrala CAN
interna de vehicul (nivel OT/vehicul neacoperit de ATT&CK Enterprise).
De aceea acest scenariu NU primeste o suma EUR (ramane N/A), la fel cum
tabelul din Dashboard Risc & Alerte lasa acest camp necompletat pentru
alertele fara legatura FAIR documentata.
"""

from modules import risk_dashboard

TECHNIQUE_RANSOMWARE = "T1486"

CAN_BUS_CVE_ID = "CVE-2026-AUMO-003"
CAN_BUS_EMB3D_ID = "TID-407"


def obtine_impact_ransomware() -> tuple:
    """
    Returneaza (nume_scenariu, expunere_eur) pentru scenariul ransomware
    T1486, delegand integral catre risk_dashboard.leaga_impact_fair — nicio
    cifra noua nu e calculata sau hardcodata in acest modul.
    """
    return risk_dashboard.leaga_impact_fair(TECHNIQUE_RANSOMWARE)


def render_incident_sim_tab() -> None:
    """Render Streamlit pentru tab-ul 'Simulare Incidente' (Job 8)."""
    import streamlit as st

    st.subheader("Simulare Incidente (ilustrativ)")
    st.caption(
        "Date ILUSTRATIVE POC. Cele doua butoane de mai jos declanseaza o "
        "alerta simulata, la cerere — nu exista senzori sau flux de date "
        "live in acest POC. Scopul este demonstrativ: cum ar arata o "
        "alerta corelata cu impactul financiar deja cuantificat in celelalte "
        "tab-uri."
    )

    col1, col2 = st.columns(2)

    with col1:
        if st.button("Simuleaza Ransomware (T1486)", key="btn_sim_ransomware"):
            nume_scenariu, expunere_eur = obtine_impact_ransomware()
            if expunere_eur is not None:
                st.error(
                    f"ALERTA (simulata, declansata manual): Scenariu ransomware "
                    f"(ATT&CK {TECHNIQUE_RANSOMWARE} — Impact / criptare date). "
                    f"Scenariu FAIR asociat: '{nume_scenariu}'. "
                    f"Pierdere anuala expusa (Loss Exposure): "
                    f"{expunere_eur:,.0f} EUR/an "
                    f"(aceeasi valoare ca in tab-ul 'Dashboard Risc & Alerte')."
                )
            else:
                st.error(
                    f"ALERTA (simulata, declansata manual): Scenariu ransomware "
                    f"(ATT&CK {TECHNIQUE_RANSOMWARE}). Nu exista in acest "
                    "moment o legatura documentata catre un scenariu FAIR "
                    "calculat — suma EUR ramane N/A (nu este inventata)."
                )

    with col2:
        if st.button("Simuleaza Anomalie CAN Bus", key="btn_sim_can"):
            st.warning(
                "ALERTA (simulata, declansata manual): Scenariu de anomalie "
                f"pe magistrala CAN la {CAN_BUS_CVE_ID} (componenta CAN-Gateway-Module; "
                f"EMB3D {CAN_BUS_EMB3D_ID} — Missing Message Replay Protection). "
                "Acest scenariu NU are un technique_id ATT&CK Enterprise "
                "asociat (vezi modules/osint.py — niciun ID MITRE verificat "
                "nu descrie specific acest nivel OT/vehicul) si, in "
                "consecinta, NU are o suma EUR calculata — impact estimat: N/A."
            )
