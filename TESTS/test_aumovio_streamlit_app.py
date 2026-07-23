"""Regression tests for the standalone Aumovio threat dashboard."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from aumovio_streamlit_app import (
    load_vulnerability_snapshot,
    map_threat_text,
)


def test_snapshot_has_sources_and_explicit_cvss_versions():
    frame = load_vulnerability_snapshot()
    assert len(frame) == 5
    assert frame["Source"].str.startswith("https://").all()
    assert set(frame["CVSS version"]) == {"3.1", "4.0"}
    assert not frame["POC workflow status"].isin(["Open", "Mitigated"]).any()


def test_mapper_maps_uds_with_explainable_evidence():
    result = map_threat_text(
        "Malformed UDS diagnostic message causes a buffer overflow and denial of service on an ECU."
    )
    assert result["r155_category"] == "Vehicle communication channels / diagnostics"
    assert "Tampering" in result["stride"]
    assert result["severity"] == "High"
    assert result["matched_keywords"]


def test_mapper_does_not_force_unknown_text_into_r155():
    result = map_threat_text("An unusual issue requires specialist investigation.")
    assert result["r155_category"].startswith("UNMAPPED")
    assert result["confidence"] == "Low"


def test_mapper_rejects_empty_text():
    with pytest.raises(ValueError):
        map_threat_text("   ")


def test_streamlit_app_smoke():
    app_path = Path(__file__).resolve().parents[1] / "aumovio_streamlit_app.py"
    app = AppTest.from_file(str(app_path), default_timeout=20).run()
    assert not app.exception
    assert app.title
    for page in app.radio[0].options:
        app.radio[0].set_value(page).run()
        assert not app.exception, page
