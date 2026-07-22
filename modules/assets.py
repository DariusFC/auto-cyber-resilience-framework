"""
modules/assets.py

Inventar de active ILUSTRATIV, pentru un proiect POC academic.
NU reprezinta inventarul real de sisteme de productie Aumovio — tipurile de
active enumerate (Databricks, Fairnet, Cisco VPN etc.) sunt exemple generice
de suprafata de atac auto/IT, folosite doar pentru a demonstra mecanismul de
evaluare a riscului (R155 / NIS2 / Open FAIR).

Format suportat: CSV si JSON (nume activ, tip, criticitate).
"""

import json
from io import StringIO
from typing import List

import pandas as pd

COLOANE = ["nume", "tip", "criticitate"]
NIVELE_CRITICITATE = ["Critic", "Ridicat", "Mediu", "Scazut"]


def default_inventory() -> pd.DataFrame:
    """
    Inventar implicit ilustrativ, folosit doar ca punct de plecare in UI.
    Toate numele/tipurile sunt exemple generice de suprafata de atac,
    nu sisteme reale confirmate ale Aumovio.
    """
    date = [
        ("Databricks Workspace (ilustrativ)", "Platforma date/analytics", "Ridicat"),
        ("Lakebase (ilustrativ)", "Stocare date", "Ridicat"),
        ("UC Functions (ilustrativ)", "Automatizare/functii cloud", "Mediu"),
        ("MCP Server On-Premise (ilustrativ)", "Integrare agenti AI", "Critic"),
        ("UiPath Orchestrator (ilustrativ)", "Automatizare RPA", "Mediu"),
        ("Fairnet Criptat On-Premise (ilustrativ)", "Retea/stocare criptata", "Critic"),
        ("Cisco VPN Gateway (ilustrativ)", "Acces la distanta", "Ridicat"),
        ("CrowdStrike XDR (ilustrativ)", "Detectie si raspuns", "Ridicat"),
        ("Blueprint arhitectura electronica EE (ilustrativ)", "Proprietate intelectuala", "Critic"),
        ("Depozit chei criptografice (ilustrativ)", "Management chei", "Critic"),
        ("Repozitoriu firmware (ilustrativ)", "Cod/firmware vehicul", "Critic"),
        ("Git Repository intern (ilustrativ)", "Cod sursa", "Ridicat"),
        ("SharePoint Site echipa (ilustrativ)", "Colaborare/documente", "Mediu"),
        ("Email Gateway corporate (ilustrativ)", "Comunicare", "Mediu"),
    ]
    return pd.DataFrame(date, columns=COLOANE)


def validate_inventory(df: pd.DataFrame) -> List[str]:
    """Verifica structura minima a inventarului si returneaza o lista de erori (goala daca e valid)."""
    erori = []
    for col in COLOANE:
        if col not in df.columns:
            erori.append(f"Lipseste coloana obligatorie: '{col}'")
    if erori:
        return erori

    # Coloanele obligatorii de identificare nu trebuie sa contina valori goale/NaN
    for col in ("nume", "tip", "criticitate"):
        serie = df[col]
        gol = serie.isna() | (serie.astype(str).str.strip() == "")
        if gol.any():
            randuri = [pozitie + 1 for pozitie, este_gol in enumerate(gol.tolist()) if este_gol]
            erori.append(
                f"Coloana obligatorie '{col}' contine valori goale/lipsa "
                f"pe randurile: {randuri}"
            )

    valori_invalide = {
        str(v) for v in df["criticitate"].dropna().unique()
        if str(v).strip() and v not in NIVELE_CRITICITATE
    }
    if valori_invalide:
        erori.append(
            f"Valori de criticitate necunoscute: {sorted(valori_invalide)}. "
            f"Valori acceptate: {NIVELE_CRITICITATE}"
        )
    return erori


def to_csv_bytes(df: pd.DataFrame) -> bytes:
    return df.to_csv(index=False).encode("utf-8")


def to_json_bytes(df: pd.DataFrame) -> bytes:
    return df.to_json(orient="records", indent=2, force_ascii=False).encode("utf-8")


def from_csv(file_like) -> pd.DataFrame:
    content = file_like.read()
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return pd.read_csv(StringIO(content))


def from_json(file_like) -> pd.DataFrame:
    content = file_like.read()
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return pd.DataFrame(json.loads(content))


def summarize(df: pd.DataFrame) -> dict:
    """
    Calculeaza distributia pe tip si criticitate direct din datele curente
    (fara valori hardcodate) — folosit pentru KPI-uri afisate in UI.
    """
    if df.empty:
        return {"total_active": 0, "pe_criticitate": {}, "pe_tip": {}}

    return {
        "total_active": int(len(df)),
        "pe_criticitate": df["criticitate"].value_counts().to_dict(),
        "pe_tip": df["tip"].value_counts().to_dict(),
    }
