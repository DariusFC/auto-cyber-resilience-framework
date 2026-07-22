"""
TESTS/test_nis2.py

Teste unitare pentru sumarul de acoperire NIS2 (modules/nis2.py).

Acopera compute_coverage_summary: procent 100% cand toate obligatiile sunt
implementate, 0% cand niciuna nu este implementata, un caz mixt (Implementat = 1
punct, Partial = 0.5 puncte) si tratarea cazului total == 0.
"""

import pytest

from modules import nis2


def test_toate_implementate_da_100_procent():
    status = {ob.id: "Implementat" for ob in nis2.NIS2_OBLIGATIONS}
    rezumat = nis2.compute_coverage_summary(status)
    assert rezumat["total"] == len(nis2.NIS2_OBLIGATIONS)
    assert rezumat["implementat"] == len(nis2.NIS2_OBLIGATIONS)
    assert rezumat["partial"] == 0
    assert rezumat["neimplementat"] == 0
    assert rezumat["procent_acoperire"] == 100.0


def test_toate_neimplementate_da_0_procent():
    status = {ob.id: "Neimplementat" for ob in nis2.NIS2_OBLIGATIONS}
    rezumat = nis2.compute_coverage_summary(status)
    assert rezumat["implementat"] == 0
    assert rezumat["neimplementat"] == len(nis2.NIS2_OBLIGATIONS)
    assert rezumat["procent_acoperire"] == 0.0


def test_status_lipsa_este_tratat_ca_neimplementat():
    # Dict gol: fiecare obligatie primeste implicit "Neimplementat".
    rezumat = nis2.compute_coverage_summary({})
    assert rezumat["neimplementat"] == len(nis2.NIS2_OBLIGATIONS)
    assert rezumat["procent_acoperire"] == 0.0


def test_caz_mixt_calcul_corect():
    obligatii = nis2.NIS2_OBLIGATIONS
    total = len(obligatii)
    # Prima jumatate Implementat, a doua jumatate Partial.
    jumatate = total // 2
    status = {}
    for i, ob in enumerate(obligatii):
        status[ob.id] = "Implementat" if i < jumatate else "Partial"

    nr_implementat = jumatate
    nr_partial = total - jumatate
    scor_asteptat = nr_implementat * 1.0 + nr_partial * 0.5
    procent_asteptat = round(100.0 * scor_asteptat / total, 1)

    rezumat = nis2.compute_coverage_summary(status)
    assert rezumat["implementat"] == nr_implementat
    assert rezumat["partial"] == nr_partial
    assert rezumat["neimplementat"] == 0
    assert rezumat["procent_acoperire"] == procent_asteptat


def test_total_zero_este_tratat(monkeypatch):
    # Fortam o lista goala de obligatii pentru a acoperi ramura total == 0.
    monkeypatch.setattr(nis2, "NIS2_OBLIGATIONS", [])
    rezumat = nis2.compute_coverage_summary({})
    assert rezumat["total"] == 0
    assert rezumat["implementat"] == 0
    assert rezumat["partial"] == 0
    assert rezumat["neimplementat"] == 0
    assert rezumat["procent_acoperire"] == 0.0


def test_status_necunoscut_este_respins_explicit():
    with pytest.raises(ValueError, match="Status NIS2 invalid"):
        nis2.compute_coverage_summary({nis2.NIS2_OBLIGATIONS[0].id: "Aproape"})


def test_oug_nu_este_prezentata_cu_periodicitate_anuala_inventata():
    termene = {ob.id: ob.termen_indicativ for ob in nis2.NIS2_OBLIGATIONS}
    assert "Anual" not in termene["NIS2-02"]
    assert "cel putin anuala" not in termene["NIS2-08"]
