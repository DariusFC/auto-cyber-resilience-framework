"""
app_automotive.py

Automotive Cyber Risk & Threat Modeling — Proof of Concept academic.

Aplicatie Streamlit care demonstreaza corelarea intre trei referinte:
UN R155 Annex 5 (taxonomie amenintari auto), NIS2 / OUG 155-2024
(obligatii de conformitate) si Open FAIR (cuantificare risc, Monte Carlo).

IMPORTANT: Toate datele folosite in aceasta aplicatie sunt ILUSTRATIVE,
generate pentru un proiect de disertatie in Securitate Cibernetica.
Aplicatia NU proceseaza date reale de productie ale Aumovio.
"""

import streamlit as st
import pandas as pd
import plotly.express as px

from modules import r155, nis2, assets, scenarios, reports, attack_mapping, osint, simple_fair, risk_dashboard, guidelines, incident_sim, roadmap, export_job9, stride_mapper, uat, threat_model, ml_ids, malware_ml, autoencoder_ids, llm_ioc_extractor, xgboost_scada, llm_grc_report, adversarial_eval
from modules.fair import FairScenarioParams, PertParam, run_monte_carlo, summarize_results, default_scenario_params

st.set_page_config(
    page_title="Automotive Cyber Risk & Threat Modeling — POC",
    layout="wide",
)

DISCLAIMER_BANNER = (
    "Date ilustrative — proiect POC academic (disertatie Securitate Cibernetica). "
    "Nu se folosesc si nu se afiseaza date reale de productie Aumovio."
)


def _init_session_state() -> None:
    if "asset_df" not in st.session_state:
        st.session_state.asset_df = assets.default_inventory()
    if "nis2_status" not in st.session_state:
        st.session_state.nis2_status = {ob.id: "Neimplementat" for ob in nis2.NIS2_OBLIGATIONS}
    if "fair_params" not in st.session_state:
        st.session_state.fair_params = default_scenario_params()
    if "fair_results" not in st.session_state:
        st.session_state.fair_results = None
    if "fair_summary" not in st.session_state:
        st.session_state.fair_summary = None
    if "simple_fair_probabilitate" not in st.session_state:
        st.session_state.simple_fair_probabilitate = 0.2
    if "simple_fair_impact" not in st.session_state:
        st.session_state.simple_fair_impact = 1_000_000.0


def _pert_input(label: str, param: PertParam, key_prefix: str, step: float = 1.0, fmt: str = "%.2f") -> PertParam:
    col1, col2, col3 = st.columns(3)
    with col1:
        minim = st.number_input(f"{label} - Minim", value=float(param.minim), step=step, format=fmt, key=f"{key_prefix}_min")
    with col2:
        probabil = st.number_input(f"{label} - Cel mai probabil", value=float(param.probabil), step=step, format=fmt, key=f"{key_prefix}_probabil")
    with col3:
        maxim = st.number_input(f"{label} - Maxim", value=float(param.maxim), step=step, format=fmt, key=f"{key_prefix}_max")
    return PertParam(minim=minim, probabil=probabil, maxim=maxim)


def render_home_tab() -> None:
    st.header("Prezentare generala")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(
        """
Acest proiect este un **Proof of Concept academic** dezvoltat in cadrul unei
lucrari de disertatie de masterat in Securitate Cibernetica, folosind ca
context ilustrativ un profil de organizatie **auto / furnizor de componente
critice**.

Nucleul obligatoriu de standarde corelate in aplicatie:

- **UN R155 Annex 5** — taxonomia amenintarilor cibernetice specifice vehiculelor (7 categorii).
- **NIS2 (transpusa prin OUG 155/2024)** — obligatii de conformitate pentru profilul
  ales: entitate esentiala, sector automotive.
- **Open FAIR** — model cantitativ de risc (frecventa x magnitudine), cu
  simulare Monte Carlo pentru pierderea anuala asteptata (ALE).

Referinte secundare/optionale (mentionate, fara module dedicate complexe):
ISO/SAE 21434, ISO 27001, TISAX, VSOC — vezi tab-ul "Standarde secundare".
        """
    )
    st.info(
        "Fluxul recomandat de utilizare: (1) Inventar active -> "
        "(2) Taxonomie R155 -> (3) Conformitate NIS2 -> (4) Cuantificare Open FAIR -> "
        "(5) Scenarii ilustrative -> (6) Raport executiv."
    )


def render_assets_tab() -> None:
    st.header("Inventar de active (ilustrativ)")
    st.caption(DISCLAIMER_BANNER)

    uploaded = st.file_uploader("Incarca inventar (CSV sau JSON)", type=["csv", "json"])
    if uploaded is not None:
        try:
            if uploaded.name.endswith(".csv"):
                df_incarcat = assets.from_csv(uploaded)
            else:
                df_incarcat = assets.from_json(uploaded)
            erori = assets.validate_inventory(df_incarcat)
            if erori:
                for e in erori:
                    st.error(e)
            else:
                st.session_state.asset_df = df_incarcat
                st.success("Inventar incarcat cu succes.")
        except Exception as exc:
            st.error(f"Eroare la incarcarea fisierului: {exc}")

    st.subheader("Editare inventar curent")
    edited_df = st.data_editor(
        st.session_state.asset_df,
        num_rows="dynamic",
        column_config={
            "criticitate": st.column_config.SelectboxColumn(
                "criticitate", options=assets.NIVELE_CRITICITATE
            )
        },
        width="stretch",
        key="asset_editor",
    )
    st.session_state.asset_df = edited_df

    summary = assets.summarize(edited_df)
    st.subheader("Sumar calculat din inventarul curent")
    col1, col2 = st.columns(2)
    with col1:
        st.metric("Total active", summary["total_active"])
        if summary["pe_criticitate"]:
            fig = px.bar(
                x=list(summary["pe_criticitate"].keys()),
                y=list(summary["pe_criticitate"].values()),
                labels={"x": "Criticitate", "y": "Numar active"},
                title="Distributie pe criticitate (calculata din date)",
            )
            st.plotly_chart(fig, width="stretch")
    with col2:
        if summary["pe_tip"]:
            fig2 = px.pie(
                names=list(summary["pe_tip"].keys()),
                values=list(summary["pe_tip"].values()),
                title="Distributie pe tip de activ (calculata din date)",
            )
            st.plotly_chart(fig2, width="stretch")

    col_csv, col_json = st.columns(2)
    with col_csv:
        st.download_button(
            "Descarca inventar (CSV)", data=assets.to_csv_bytes(edited_df),
            file_name="inventar_active_ilustrativ.csv", mime="text/csv",
        )
    with col_json:
        st.download_button(
            "Descarca inventar (JSON)", data=assets.to_json_bytes(edited_df),
            file_name="inventar_active_ilustrativ.json", mime="application/json",
        )


def render_r155_tab() -> None:
    st.header("Taxonomie UN R155 Annex 5 (7 categorii de amenintari)")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(
        "Taxonomie pe baza cunostintelor publice generale despre structura "
        "Annex 5 Part A a reglementarii UN R155. Nu reproduce textul oficial."
    )
    df = pd.DataFrame(r155.as_table_rows())
    st.dataframe(df, width="stretch", hide_index=True)

    st.subheader("Detaliu categorie")
    cat_id = st.selectbox("Selecteaza categorie", [c.id for c in r155.R155_CATEGORIES],
                           format_func=lambda cid: f"{cid} — {r155.get_category_by_id(cid).nume}")
    cat = r155.get_category_by_id(cat_id)
    st.markdown(f"**{cat.nume}**")
    st.write(cat.descriere)
    st.markdown("Exemple de amenintari:")
    for ex in cat.exemple_amenintari:
        st.markdown(f"- {ex}")


def render_osint_tab() -> None:
    st.header("OSINT & Vulnerabilitati (ilustrativ)")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(
        "Feed OSINT **sintetic**, generat local pentru acest POC — nu provine "
        "dintr-un feed real (NVD/CSI Linux sau altul). ID-urile CVE afisate sunt "
        "fictive (format demonstrativ, nu corespund unor CVE reale publicate)."
    )
    st.caption(
        "Campul 'tactic' afiseaza tactica relevanta pentru scenariul descris, "
        "nu lista completa a tacticilor asociate tehnicii MITRE; validatorul "
        "accepta numai o tactica permisa de allowlist-ul tehnicii."
    )

    df = osint.ingest_osint_feed()
    df_mapat = osint.with_r155_mapping(df)

    erori = osint.validate_osint_structure(df)
    if erori:
        for eroare in erori:
            st.error(eroare)
        return

    erori_continut = osint.validate_osint_feed_rules(df)
    if erori_continut:
        st.warning("Erori de validare a continutului feed-ului OSINT (cvss/duplicate/technique_id):")
        for eroare in erori_continut:
            st.error(eroare)

    st.dataframe(df_mapat, width="stretch", hide_index=True)

    nemapate = df_mapat[~df_mapat["mapare_directa"]]
    if not nemapate.empty:
        st.warning(
            f"{len(nemapate)} inregistrare(i) cu 'threat_category' fara corespondenta "
            "directa in tabelul de mapare — marcate explicit 'UNMAPPED' (NU alocate implicit "
            "categoriei reziduale R155-C7)."
        )
        st.info(
            "Inregistrarile AI raman intentionat UNMAPPED: maparea R155 inchisa "
            "folosita de acest POC nu contine o categorie AI directa. ATLAS "
            "pastreaza trasabilitatea amenintarii fara o incadrare R155 fortata."
        )
        st.markdown("**Inregistrari UNMAPPED (nemapate direct la o categorie R155):**")
        st.dataframe(
            nemapate[["cve_id", "component", "threat_category", "categorie_r155"]],
            width="stretch",
            hide_index=True,
        )
    else:
        st.caption("Toate inregistrarile din feed au o corespondenta directa in tabelul de mapare threat_category -> R155.")


def render_risk_dashboard_tab() -> None:
    st.header("Dashboard Risc & Alerte (semafor CVSS, calculat din feed-ul sintetic curent)")
    st.caption(DISCLAIMER_BANNER)
    st.warning(
        "Date ILUSTRATIVE POC. Pragurile de semafor NU sunt o alegere arbitrara: "
        "urmeaza benzile oficiale CVSS v3.1 (FIRST.org — Qualitative Severity "
        "Rating Scale): Critical 9.0-10.0 si High 7.0-8.9 -> Rosu; "
        "Medium 4.0-6.9 -> Galben; Low 0.1-3.9 -> Verde. Toate numerele de mai "
        "jos sunt calculate LIVE din feed-ul OSINT curent (_data/osint_feed.json), "
        "nu sunt cifre fixe."
    )

    df = risk_dashboard.incarca_dashboard_df()
    sumar = risk_dashboard.sumar_semafor(df)
    severitati = df["severitate_cvss"].value_counts()

    col1, col2, col3 = st.columns(3)
    col1.metric(f"{risk_dashboard.EMOJI_NIVEL[risk_dashboard.NIVEL_ROSU]} Rosu (Critical/High)", sumar[risk_dashboard.NIVEL_ROSU])
    col2.metric(f"{risk_dashboard.EMOJI_NIVEL[risk_dashboard.NIVEL_GALBEN]} Galben (Medium)", sumar[risk_dashboard.NIVEL_GALBEN])
    col3.metric(f"{risk_dashboard.EMOJI_NIVEL[risk_dashboard.NIVEL_VERDE]} Verde (Low)", sumar[risk_dashboard.NIVEL_VERDE])
    st.caption(
        f"Detaliu banda Rosie: {int(severitati.get('Critical', 0))} Critical si "
        f"{int(severitati.get('High', 0))} High. Semaforul le grupeaza pentru "
        "prioritizare, dar severitatile CVSS raman distincte."
    )

    if sumar["unmapped_r155"] > 0:
        st.info(
            f"Din cele {sumar['total']} inregistrari, {sumar['unmapped_r155']} au "
            "categoria R155 'UNMAPPED' (fara corespondenta directa in tabelul de "
            "mapare) — NU sunt ascunse, sunt incluse in tabelul de mai jos daca "
            "sunt in banda Rosie."
        )
    else:
        st.caption("Toate inregistrarile au o corespondenta directa in taxonomia R155.")

    st.subheader("Alerte in banda Rosie (Critical/High)")
    df_rosu = risk_dashboard.tabel_alerte_rosii(df)
    if df_rosu.empty:
        st.caption("Nicio alerta in banda Rosie in feed-ul curent.")
    else:
        st.dataframe(df_rosu, width="stretch", hide_index=True)
        st.caption(
            "Coloana 'Impact estimat (EUR/an)' este completata DOAR cand exista o "
            "legatura documentata intre technique_id si un scenariu Open FAIR "
            "existent (modules/simple_fair.py). Cand nu exista o legatura directa, "
            "campul ramane 'N/A' — nu este inventata o suma."
        )

    with st.expander("Ghid rapid pentru management (Financiar / HR / CIO)"):
        st.markdown(
            "- **Financiar/CFO:** coloana 'Impact estimat (EUR/an)' arata expunerea "
            "financiara anualizata ilustrativa, DOAR pentru alertele legate direct "
            "de un scenariu Open FAIR deja cuantificat (vezi tab-urile 'Open FAIR' "
            "si 'Cuantificare Simpla'). Absenta unei sume (N/A) nu inseamna risc "
            "zero — inseamna ca nu exista inca un scenariu FAIR asociat.\n"
            "- **HR:** alertele din categoria R155-C4 (actiuni umane neintentionate) "
            "si scenariile de tip phishing/MFA bypass indica nevoia de training si "
            "constientizare periodica a personalului.\n"
            "- **CIO/CISO:** cardurile Rosu/Galben/Verde ofera o prioritizare rapida "
            "a remedierii — alertele Rosii (Critical/High CVSS) ar trebui tratate "
            "prioritar; coloana 'Mitigations' din tab-ul 'OSINT & Vulnerabilitati' "
            "detaliaza masurile tehnice recomandate per inregistrare."
        )


def render_nis2_tab() -> None:
    st.header("Conformitate NIS2 (OUG 155/2024)")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(f"**Profil evaluat:** {nis2.PROFIL_ENTITATE} — {nis2.PROFIL_SECTOR}")
    st.caption(nis2.PROFIL_DISCLAIMER)

    st.subheader("Auto-evaluare status implementare")
    for ob in nis2.NIS2_OBLIGATIONS:
        with st.expander(f"{ob.id} — {ob.titlu}"):
            st.write(ob.descriere)
            st.caption(f"Termen indicativ: {ob.termen_indicativ}")
            st.caption(f"Categorii R155 asociate: {', '.join(ob.categorii_r155_asociate)}")
            status = st.radio(
                "Status implementare",
                ["Implementat", "Partial", "Neimplementat"],
                index=["Implementat", "Partial", "Neimplementat"].index(
                    st.session_state.nis2_status.get(ob.id, "Neimplementat")
                ),
                key=f"nis2_status_{ob.id}",
                horizontal=True,
            )
            st.session_state.nis2_status[ob.id] = status

    coverage = nis2.compute_coverage_summary(st.session_state.nis2_status)
    st.subheader("Sumar acoperire (calculat din auto-evaluarea de mai sus)")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Implementate", coverage["implementat"])
    col2.metric("Partiale", coverage["partial"])
    col3.metric("Neimplementate", coverage["neimplementat"])
    col4.metric("Procent acoperire", f"{coverage['procent_acoperire']}%")
    st.caption("Formula: procent = 100 x (implementat x 1 + partial x 0.5) / total obligatii.")


def render_fair_tab() -> None:
    st.header("Cuantificare risc Open FAIR (simulare Monte Carlo)")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(
        "Model: **Risc (ALE) = Frecventa Evenimente de Pierdere (LEF) x Magnitudine Pierdere (LM)**, "
        "unde LEF = TEF x Vulnerabilitate, iar LM = Pierdere primara + Pierdere secundara efectiva."
    )
    st.info(
        "Nota metodologica: ALE = LEF x LM reprezinta pierderea anuala ASTEPTATA (medie). "
        "Pentru evenimente rare (LEF < 1), distributia ALE afisata mai jos NU este "
        "distributia pierderilor anuale efectiv realizate (aceasta ar fi zero-inflata: "
        "in majoritatea anilor pierderea reala este zero, iar in anii cu eveniment este "
        "de ordinul magnitudinii pierderii). Este o simplificare Open FAIR asumata si "
        "declarata explicit in acest POC."
    )

    preset = st.selectbox(
        "Incarca un set de parametri predefinit (ilustrativ)",
        ["Personalizat (curent)"] + list(scenarios.SCENARIO_LIBRARY.keys()),
    )
    if preset != "Personalizat (curent)":
        if st.button("Aplica setul de parametri selectat"):
            st.session_state.fair_params = scenarios.SCENARIO_LIBRARY[preset]()
            st.rerun()

    params: FairScenarioParams = st.session_state.fair_params
    nume_scenariu = st.text_input("Nume scenariu", value=params.nume_scenariu)

    st.subheader("Frecventa Evenimente de Amenintare (TEF) — evenimente/an")
    tef = _pert_input("TEF", params.tef, "tef", step=0.1)

    st.subheader("Vulnerabilitate (probabilitate 0-1)")
    vuln = _pert_input("Vulnerabilitate", params.vulnerabilitate, "vuln", step=0.01)

    st.subheader("Pierdere primara (EUR)")
    pierdere_primara = _pert_input("Pierdere primara", params.pierdere_primara, "pp", step=1000.0, fmt="%.0f")

    st.subheader("Frecventa pierderii secundare (probabilitate 0-1)")
    freq_secundara = _pert_input("Frecventa pierdere secundara", params.frecventa_pierdere_secundara, "fps", step=0.01)

    st.subheader("Pierdere secundara (EUR)")
    pierdere_secundara = _pert_input("Pierdere secundara", params.pierdere_secundara, "ps", step=1000.0, fmt="%.0f")

    iterations = st.slider("Numar iteratii Monte Carlo", min_value=1000, max_value=50000, value=10000, step=1000)
    seed = st.number_input("Seed generator aleator (reproductibilitate)", value=42, step=1)

    if st.button("Ruleaza simularea Monte Carlo", type="primary"):
        new_params = FairScenarioParams(
            nume_scenariu=nume_scenariu,
            tef=tef,
            vulnerabilitate=vuln,
            pierdere_primara=pierdere_primara,
            frecventa_pierdere_secundara=freq_secundara,
            pierdere_secundara=pierdere_secundara,
        )
        try:
            new_params.validate()
        except ValueError as exc:
            st.error(str(exc))
        else:
            st.session_state.fair_params = new_params
            results = run_monte_carlo(new_params, iterations=int(iterations), seed=int(seed))
            st.session_state.fair_results = results
            st.session_state.fair_summary = summarize_results(results)

    if st.session_state.fair_results is not None:
        summary = st.session_state.fair_summary
        st.subheader("Rezultate simulare (calculate din esantioane Monte Carlo)")
        col1, col2, col3 = st.columns(3)
        col1.metric("ALE mediu (EUR/an)", f"{summary['ale_mediu']:,.0f}")
        col2.metric("ALE percentila 90 (EUR/an)", f"{summary['ale_p90']:,.0f}")
        col3.metric("LEF mediu (ev./an)", f"{summary['lef_mediu']:.3f}")

        fig = px.histogram(
            st.session_state.fair_results["ale"], nbins=60,
            labels={"value": "Pierdere anuala asteptata (EUR)"},
            title="Distributia ALE — simulare Monte Carlo",
        )
        fig.add_vline(x=summary["ale_mediu"], line_dash="dash", annotation_text="Medie")
        fig.add_vline(x=summary["ale_p90"], line_dash="dot", annotation_text="P90")
        st.plotly_chart(fig, width="stretch")


def render_simple_fair_tab() -> None:
    st.header("Cuantificare Simpla (estimare orientativa)")
    st.caption(DISCLAIMER_BANNER)
    st.warning(
        "Aceasta este o CUANTIFICARE SIMPLIFICATA (estimare orientativa), NU modelul "
        "Open FAIR oficial. Formula folosita este o simpla inmultire "
        "(probabilitate anuala x impact estimat), fara simulare Monte Carlo si fara "
        "distributii PERT. Pentru analiza riguroasa (frecventa/magnitudine, "
        "distributie a pierderii, percentile), foloseste tab-ul 'Open FAIR'."
    )
    st.markdown(
        "**Formula:** Loss Exposure = probabilitate anuala x impact estimat (EUR). "
        "Un singur numar determinist, fara nuanta statistica — util pentru o discutie "
        "rapida cu management/CEO non-tehnic, nu ca substitut al analizei complete."
    )

    presetari = simple_fair.presetari_ilustrative()
    optiuni_preset = ["Personalizat (curent)"] + list(presetari.keys())
    preset_ales = st.selectbox("Incarca o presetare ilustrativa", optiuni_preset, key="simple_fair_preset_select")
    if preset_ales != "Personalizat (curent)":
        if st.button("Aplica presetarea selectata", key="simple_fair_apply_preset"):
            p = presetari[preset_ales]
            st.session_state.simple_fair_probabilitate = p.probabilitate_anuala
            st.session_state.simple_fair_impact = p.impact_eur
            st.session_state.simple_fair_preset_note = p.nota_derivare
            st.rerun()

    if st.session_state.get("simple_fair_preset_note"):
        st.caption(f"Derivare presetare aplicata: {st.session_state.simple_fair_preset_note}")

    probabilitate = st.slider(
        "Probabilitate anuala a evenimentului de pierdere",
        min_value=0.0, max_value=1.0,
        value=float(st.session_state.simple_fair_probabilitate),
        step=0.01, format="%.2f",
        key="simple_fair_prob_slider",
    )
    impact = st.slider(
        "Impact financiar estimat al unui eveniment (EUR)",
        min_value=0, max_value=20_000_000,
        value=int(st.session_state.simple_fair_impact),
        step=50_000,
        key="simple_fair_impact_slider",
    )
    st.session_state.simple_fair_probabilitate = probabilitate
    st.session_state.simple_fair_impact = float(impact)

    expunere = simple_fair.calculeaza_expunere_pierdere(probabilitate, float(impact))

    st.subheader("Loss Exposure anualizat (rezultat instantaneu)")
    st.metric("Cuantificare simplificata (estimare orientativa) — EUR/an", f"{expunere:,.0f}")
    st.caption(
        "Indicatorul vizual de prag de risc (semafor), calculat din feed-ul OSINT "
        "real, este disponibil in tab-ul 'Dashboard Risc & Alerte'."
    )

    st.markdown(
        "**Diferenta fata de tab-ul 'Open FAIR':** acolo, fiecare factor "
        "(frecventa amenintare, vulnerabilitate, pierdere primara/secundara) este "
        "descris printr-o distributie PERT (minim/cel mai probabil/maxim) si "
        "esantionat prin simulare Monte Carlo, rezultand o distributie completa a "
        "pierderii anuale asteptate (medie, mediana, percentile). Aici, in schimb, "
        "probabilitatea si impactul sunt doua numere fixe, alese direct de "
        "utilizator (sau preluate dintr-o presetare), inmultite o singura data."
    )


def render_scenarios_tab() -> None:
    st.header("Scenarii ilustrative de risc")
    st.caption(DISCLAIMER_BANNER)

    st.subheader("Scenarii FAIR predefinite (parametri ilustrativi)")
    for nume, factory in scenarios.SCENARIO_LIBRARY.items():
        with st.expander(nume):
            p = factory()
            st.markdown(
                f"- TEF: min={p.tef.minim}, probabil={p.tef.probabil}, max={p.tef.maxim} evenimente/an\n"
                f"- Vulnerabilitate: min={p.vulnerabilitate.minim}, probabil={p.vulnerabilitate.probabil}, max={p.vulnerabilitate.maxim}\n"
                f"- Pierdere primara (EUR): min={p.pierdere_primara.minim:,.0f}, "
                f"probabil={p.pierdere_primara.probabil:,.0f}, max={p.pierdere_primara.maxim:,.0f}\n"
                f"- Frecventa pierdere secundara: min={p.frecventa_pierdere_secundara.minim}, "
                f"probabil={p.frecventa_pierdere_secundara.probabil}, max={p.frecventa_pierdere_secundara.maxim}\n"
                f"- Pierdere secundara (EUR): min={p.pierdere_secundara.minim:,.0f}, "
                f"probabil={p.pierdere_secundara.probabil:,.0f}, max={p.pierdere_secundara.maxim:,.0f}"
            )
            st.caption("Pentru a rula simularea Monte Carlo pentru acest scenariu, selecteaza-l in tab-ul 'Open FAIR'.")

    st.subheader("Mapare ilustrativa: Indirect Prompt Injection -> risc AI over-privileged")
    st.caption(
        "Tabel static, analiza calitativa — fara mecanism de detectie automata "
        "in acest POC."
    )
    df_ipi = pd.DataFrame(scenarios.ipi_mapping_table())
    st.dataframe(df_ipi, width="stretch", hide_index=True)


def render_attack_mapping_tab() -> None:
    st.header("Mapare ATT&CK / CAPEC (trasabilitate R155)")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(
        "Corelare calitativa intre cele 7 categorii UN R155 Annex 5 si straturile "
        "publice de amenintare: CAPEC (attack pattern), CWE (slabiciune), "
        "Auto-ISAC Automotive Threat Matrix (tactica) si MITRE ATT&CK for ICS "
        "(doar unde exista relevanta OT/productie)."
    )
    df = pd.DataFrame(attack_mapping.as_table_rows())
    st.dataframe(df, width="stretch", hide_index=True)

    st.info(
        "Tabel ILUSTRATIV: ID-urile CAPEC/CWE/ATT&CK for ICS sunt exemple "
        "reprezentative alese pentru demonstratie academica, construite pe "
        "structura publica generala a acestor taxonomii. NU reproduce mapările "
        "proprietare din articolul ACM (DOI 10.1145/3644075, neaccesat full-text). "
        "A se verifica fata de sursele oficiale (capec.mitre.org, cwe.mitre.org, "
        "attack.mitre.org, Auto-ISAC ATM) inainte de utilizare reala."
    )
    st.caption(
        "Surse citate: Auto-ISAC Automotive Threat Matrix "
        "(blockharbor.io/blog/an-introduction-into-the-automotive-threat-matrix); "
        "ACM Transactions on Privacy and Security (2024), DOI 10.1145/3644075; "
        "MITRE ATT&CK ICS + Enterprise (ATT&CK core nu are matrice automotive dedicata)."
    )


def render_secondary_standards_tab() -> None:
    st.header("Standarde secundare / optionale (referinte)")
    st.caption(DISCLAIMER_BANNER)
    st.markdown(
        """
Aceste standarde sunt mentionate ca **referinte secundare/optionale** in acest
POC, fara module de calcul dedicate (nucleul obligatoriu ramane R155 + NIS2 + Open FAIR):

- **ISO/SAE 21434** — Managementul ingineriei securitatii cibernetice pentru vehicule
  rutiere (ciclu de viata, TARA - Threat Analysis and Risk Assessment).
- **ISO/IEC 27001** — Sistem de management al securitatii informatiei (SMSI).
- **TISAX** (Trusted Information Security Assessment Exchange) — schema de
  evaluare a securitatii informatiei specifica industriei auto.
- **VSOC** (Vehicle Security Operations Center) — capabilitate de monitorizare
  si raspuns la incidente specifica securitatii vehiculelor conectate.

Corelarea detaliata a acestor standarde cu R155/NIS2/Open FAIR ramane in
afara scopului acestei versiuni a POC-ului.
        """
    )


def render_report_tab() -> None:
    st.header("Raport executiv")
    st.caption(DISCLAIMER_BANNER)

    asset_summary = assets.summarize(st.session_state.asset_df)
    nis2_coverage = nis2.compute_coverage_summary(st.session_state.nis2_status)
    fair_summary = st.session_state.fair_summary
    fair_scenario_name = st.session_state.fair_params.nume_scenariu if st.session_state.fair_results is not None else None
    ipi_table = scenarios.ipi_mapping_table()

    if fair_summary is None:
        st.warning(
            "Nu a fost inca rulata o simulare Open FAIR in aceasta sesiune. "
            "Raportul va fi generat fara sectiunea de cuantificare a riscului. "
            "Ruleaza simularea in tab-ul 'Open FAIR' pentru un raport complet."
        )

    if st.button("Genereaza raport executiv (Markdown)", type="primary"):
        raport_md = reports.generate_executive_report(
            asset_summary=asset_summary,
            nis2_coverage=nis2_coverage,
            fair_summary=fair_summary,
            fair_scenario_name=fair_scenario_name,
            ipi_table=ipi_table,
        )
        st.session_state.last_report_md = raport_md

    if st.session_state.get("last_report_md"):
        st.markdown("---")
        st.markdown(st.session_state.last_report_md)
        st.download_button(
            "Descarca raport (Markdown)",
            data=st.session_state.last_report_md.encode("utf-8"),
            file_name="raport_executiv_poc.md",
            mime="text/markdown",
        )


def main() -> None:
    _init_session_state()

    st.title("Automotive Cyber Risk & Threat Modeling — POC academic")
    st.caption("Context ilustrativ: Aumovio / industria automotive")
    st.caption(DISCLAIMER_BANNER)

    tabs = st.tabs([
        "Prezentare",
        "Inventar active",
        "Taxonomie R155",
        "Conformitate NIS2",
        "Open FAIR",
        "Cuantificare Simpla",
        "Scenarii ilustrative",
        "Mapare ATT&CK/CAPEC",
        "Standarde secundare",
        "Raport executiv",
        "OSINT & Vulnerabilitati",
        "Dashboard Risc & Alerte",
        "Ghiduri Cross-Departament",
        "Simulare Incidente (JOB 8)",
        "UAT & Feedback (JOB 8)",
        "Viziune Strategica / Roadmap",
        "Livrabile Finale (JOB 9)",
        "Matrice R155 & STRIDE",
        "Threat Model & Risc",
        "ML-IDS (Isolation Forest)",
        "Detectie Malware (ML)",
        "Autoencoder (Anomalii Complexe)",
        "Extractie IOC (LLM local)",
        "XGBoost SCADA (ICS)",
        "Raport GRC (LLM local)",
        "Adversarial ML (Evasion Test)",
    ])

    with tabs[0]:
        render_home_tab()
    with tabs[1]:
        render_assets_tab()
    with tabs[2]:
        render_r155_tab()
    with tabs[3]:
        render_nis2_tab()
    with tabs[4]:
        render_fair_tab()
    with tabs[5]:
        render_simple_fair_tab()
    with tabs[6]:
        render_scenarios_tab()
    with tabs[7]:
        render_attack_mapping_tab()
    with tabs[8]:
        render_secondary_standards_tab()
    with tabs[9]:
        render_report_tab()
    with tabs[10]:
        render_osint_tab()
    with tabs[11]:
        render_risk_dashboard_tab()
    with tabs[12]:
        guidelines.render_guidelines_tab()
    with tabs[13]:
        incident_sim.render_incident_sim_tab()
    with tabs[14]:
        uat.render_uat_section()
    with tabs[15]:
        roadmap.render_roadmap_tab()
    with tabs[16]:
        export_job9.render_job9_export_section()
    with tabs[17]:
        stride_mapper.render_stride_mapper_tab()
    with tabs[18]:
        threat_model.render_threat_model_tab()
    with tabs[19]:
        ml_ids.render_ml_ids_tab()
    with tabs[20]:
        malware_ml.render_malware_ml_tab()
    with tabs[21]:
        autoencoder_ids.render_autoencoder_tab()
    with tabs[22]:
        llm_ioc_extractor.render_llm_ioc_tab()
    with tabs[23]:
        xgboost_scada.render_xgboost_scada_tab()
    with tabs[24]:
        llm_grc_report.render_llm_grc_report_tab()
    with tabs[25]:
        adversarial_eval.render_adversarial_eval_tab()


if __name__ == "__main__":
    main()
