"""
modules/scenarios.py

Scenarii de risc ILUSTRATIVE, folosite pentru a demonstra corelarea intre
UN R155 Annex 5, NIS2 si Open FAIR intr-un proiect POC academic.

Continut:
1. Scenariu "ransomware tip Continental 2022" — scenariu FAIR cuantificat
   ilustrativ (parametri demonstrativi, NU date reale despre incidentul Continental
   sau despre Aumovio).
2. Scenariu "compromitere chei criptografice Fairnet On-Premise" — scenariu
   FAIR cuantificat ilustrativ.
3. Tabel static de mapare: vector de Indirect Prompt Injection (IPI)
   -> risc de agent AI over-privileged -> categorie R155 asociata
   -> forma de pierdere Open FAIR relevanta.
   Acest tabel este static/ilustrativ — NU exista un mecanism de detectie
   automata a atacurilor IPI in acest POC.
"""

from typing import List

from modules.fair import FairScenarioParams, PertParam


def scenario_ransomware_continental_style() -> FairScenarioParams:
    """
    Scenariu ilustrativ inspirat generic de tipare cunoscute public de atacuri
    ransomware asupra furnizorilor auto (ex. Continental, 2022) — parametrii
    numerici sunt ipoteze demonstrative pentru acest POC, nu cifre confirmate
    ale incidentului real sau ale Aumovio.
    """
    return FairScenarioParams(
        nume_scenariu="Ransomware tip Continental 2022 (ilustrativ)",
        tef=PertParam(minim=0.3, probabil=0.8, maxim=2.0),
        vulnerabilitate=PertParam(minim=0.1, probabil=0.25, maxim=0.5),
        pierdere_primara=PertParam(minim=500_000, probabil=3_000_000, maxim=15_000_000),
        frecventa_pierdere_secundara=PertParam(minim=0.3, probabil=0.6, maxim=0.9),
        pierdere_secundara=PertParam(minim=200_000, probabil=2_000_000, maxim=10_000_000),
    )


def scenario_fairnet_key_compromise() -> FairScenarioParams:
    """
    Scenariu ilustrativ: compromiterea/extragerea cheilor criptografice
    folosite de reteaua Fairnet On-Premise (criptare simetrica), permitand
    decriptarea de trafic/date sensibile. Parametri demonstrativi.
    """
    return FairScenarioParams(
        nume_scenariu="Compromitere chei criptografice Fairnet On-Premise (ilustrativ)",
        tef=PertParam(minim=0.1, probabil=0.4, maxim=1.2),
        vulnerabilitate=PertParam(minim=0.05, probabil=0.15, maxim=0.35),
        pierdere_primara=PertParam(minim=300_000, probabil=1_500_000, maxim=6_000_000),
        frecventa_pierdere_secundara=PertParam(minim=0.4, probabil=0.7, maxim=0.95),
        pierdere_secundara=PertParam(minim=500_000, probabil=4_000_000, maxim=20_000_000),
    )


SCENARIO_LIBRARY = {
    "Ransomware tip Continental 2022 (ilustrativ)": scenario_ransomware_continental_style,
    "Compromitere chei criptografice Fairnet On-Premise (ilustrativ)": scenario_fairnet_key_compromise,
}


def ipi_mapping_table() -> List[dict]:
    """
    Tabel static ilustrativ de mapare intre vectorii de Indirect Prompt
    Injection (IPI), riscul de agent AI over-privileged rezultat, categoria
    R155 asociata si forma de pierdere Open FAIR relevanta.

    Acesta NU este un mecanism de detectie automata — este un instrument de
    analiza calitativa pentru a sustine discutia despre riscurile AI in
    contextul standardelor auto (R155/NIS2) si al modelului Open FAIR.
    """
    return [
        {
            "Vector IPI": "Email (continut extern necontrolat citit de agent AI)",
            "Risc agent over-privileged": "Executarea de actiuni neautorizate (ex. trimitere date, aprobare workflow) pe baza de instructiuni ascunse in email",
            "Categorie R155 asociata": "R155-C4 (actiuni umane neintentionate) / R155-C7 (control insuficient)",
            "Forma pierdere Open FAIR": "Pierdere primara (raspuns la incident) + pierdere secundara (reputatie)",
        },
        {
            "Vector IPI": "SharePoint / documente colaborative",
            "Risc agent over-privileged": "Extragerea sau exfiltrarea de documente sensibile prin instructiuni injectate in continutul indexat",
            "Categorie R155 asociata": "R155-C5 (conectivitate externa) / R155-C6 (manipulare date)",
            "Forma pierdere Open FAIR": "Pierdere primara (investigatie) + pierdere secundara (amenzi/reglementare)",
        },
        {
            "Vector IPI": "Databricks (notebook-uri, metadate, comentarii)",
            "Risc agent over-privileged": "Agentul AI cu acces la UC Functions executa operatii neautorizate asupra datelor de productie",
            "Categorie R155 asociata": "R155-C1 (servere back-end) / R155-C6 (manipulare date)",
            "Forma pierdere Open FAIR": "Pierdere primara (refacere date) + pierdere secundara (intrerupere operationala)",
        },
        {
            "Vector IPI": "Git Repository (README, issue-uri, comentarii cod)",
            "Risc agent over-privileged": "Agentul AI cu acces la pipeline CI/CD introduce/aproba modificari de cod malitioase",
            "Categorie R155 asociata": "R155-C3 (proceduri de update) / R155-C6 (manipulare cod)",
            "Forma pierdere Open FAIR": "Pierdere primara (remediere cod) + pierdere secundara (intarziere livrare/reputatie)",
        },
    ]
