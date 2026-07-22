"""Teste pentru raportul executiv derivat exclusiv din datele primite."""

from modules import nis2, reports


def test_raportul_foloseste_valori_primite_si_disclaimerul_profilului():
    raport = reports.generate_executive_report(
        asset_summary={"total_active": 3, "pe_criticitate": {"Critic": 2}},
        nis2_coverage={
            "total": 10,
            "implementat": 2,
            "partial": 3,
            "neimplementat": 5,
            "procent_acoperire": 35.0,
        },
    )
    assert "Numar total de active in inventar: **3**" in raport
    assert "**35.0%**" in raport
    assert nis2.PROFIL_DISCLAIMER in raport


def test_raportul_nu_inventeaza_rezultate_fair_cand_lipsesc():
    raport = reports.generate_executive_report(
        asset_summary={"total_active": 0, "pe_criticitate": {}},
        nis2_coverage={},
        fair_summary=None,
    )
    assert "ALE — mediana" not in raport
