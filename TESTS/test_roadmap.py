"""Teste pentru roadmap-ul strategic suplimentar, separat de JOB 8 si JOB 9."""

from modules import roadmap
from modules.roadmap import STADIU_ACTUAL_NOTA


def test_roadmap_este_importabil():
    assert callable(roadmap.render_roadmap_tab)


def test_roadmap_nu_afirma_ca_aplicatia_e_100_procente_finalizata():
    continut_afisat = " ".join(
        [STADIU_ACTUAL_NOTA]
        + [item["titlu"] + " " + item["descriere"] for item in roadmap.ROADMAP_ITEMS]
    ).lower()
    assert "100% finalizat" not in continut_afisat
    assert "aplicatia este 100%" not in continut_afisat
    assert "viitoare" in continut_afisat


def test_roadmap_are_cel_putin_patru_directii_descrise():
    assert len(roadmap.ROADMAP_ITEMS) >= 4
    for item in roadmap.ROADMAP_ITEMS:
        assert "titlu" in item and "descriere" in item


def test_roadmap_nu_mai_contine_exportul_job9():
    """JOB 9 are un singur owner UI: modules/export_job9.py."""
    assert not hasattr(roadmap, "_render_export_section")
