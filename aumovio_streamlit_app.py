"""
Aumovio Automotive Threat Intelligence Dashboard — academic POC.

The application uses a locally curated vulnerability snapshot. It performs no
network calls and does not claim real-time coverage. The threat mapper is a
deterministic, explainable rules engine, not an LLM or trained AI model.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from typing import Iterable

import pandas as pd
import plotly.express as px
import streamlit as st


SNAPSHOT_DATE = date(2026, 7, 23)
DISCLAIMER = (
    "Academic POC using a curated public-data snapshot. It is not an Aumovio "
    "production system, a live vulnerability feed, a CSMS certification, or "
    "legal/conformity evidence."
)


@st.cache_data
def load_vulnerability_snapshot() -> pd.DataFrame:
    """Return a curated, source-attributed vulnerability snapshot."""
    records = [
        {
            "CVE": "CVE-2026-54413",
            "Component": "driftregion iso14229 / UDS",
            "CVSS": 8.2,
            "CVSS version": "3.1",
            "Severity": "High",
            "Published": "2026-06-14",
            "R155 analytical category": "Vehicle communication channels / diagnostics",
            "Scope note": "Automotive UDS deployments; applicability depends on affected integration.",
            "POC workflow status": "Review",
            "Source": "https://www.cve.org/CVERecord?id=CVE-2026-54413",
        },
        {
            "CVE": "CVE-2026-37530",
            "Component": "Automotive Grade Linux uds-c",
            "CVSS": 7.5,
            "CVSS version": "3.1",
            "Severity": "High",
            "Published": "2026-05-01",
            "R155 analytical category": "Vehicle communication channels / diagnostics",
            "Scope note": "Automotive ECU/UDS implementation.",
            "POC workflow status": "Review",
            "Source": "https://nvd.nist.gov/vuln/detail/CVE-2026-37530",
        },
        {
            "CVE": "CVE-2026-49319",
            "Component": "Remote Keyless Entry System (RKES)",
            "CVSS": 6.5,
            "CVSS version": "3.1",
            "Severity": "Medium",
            "Published": "2026-06-25",
            "R155 analytical category": "Vehicle communication channels / external RF",
            "Scope note": "Confirmed automotive RKES replay weakness.",
            "POC workflow status": "Review",
            "Source": "https://nvd.nist.gov/vuln/detail/CVE-2026-49319",
        },
        {
            "CVE": "CVE-2026-22100",
            "Component": "EVbee DC-80 / OCPP DataTransfer",
            "CVSS": 8.6,
            "CVSS version": "4.0",
            "Severity": "High",
            "Published": "2026-07-13",
            "R155 analytical category": "External connectivity / back-end ecosystem",
            "Scope note": "Charging infrastructure; R155 vehicle-type scope requires case review.",
            "POC workflow status": "Review",
            "Source": "https://nvd.nist.gov/vuln/detail/CVE-2026-22100",
        },
        {
            "CVE": "CVE-2026-31513",
            "Component": "Linux Bluetooth L2CAP",
            "CVSS": 8.1,
            "CVSS version": "3.1",
            "Severity": "High",
            "Published": "2026-04-22",
            "R155 analytical category": "External connectivity / communication channels",
            "Scope note": "Generic Linux kernel issue; automotive relevance is deployment-dependent.",
            "POC workflow status": "Review",
            "Source": "https://nvd.nist.gov/vuln/detail/CVE-2026-31513",
        },
    ]
    frame = pd.DataFrame(records)
    frame["Published"] = pd.to_datetime(frame["Published"]).dt.date
    return frame


@dataclass(frozen=True)
class MappingRule:
    name: str
    keywords: tuple[str, ...]
    r155_category: str
    stride: tuple[str, ...]
    rationale: str


MAPPING_RULES = (
    MappingRule(
        "Update integrity",
        ("ota", "firmware", "software update", "update package", "bootloader"),
        "Update process",
        ("Tampering", "Elevation of Privilege"),
        "Update artifacts and installation paths require integrity, authenticity, and authorization controls.",
    ),
    MappingRule(
        "In-vehicle diagnostics",
        ("can bus", "can", "ecu", "uds", "iso14229", "iso 14229", "obd", "diagnostic"),
        "Vehicle communication channels / diagnostics",
        ("Tampering", "Denial of Service"),
        "The text refers to in-vehicle or diagnostic communication and possible message or service manipulation.",
    ),
    MappingRule(
        "Wireless/external interface",
        ("bluetooth", "l2cap", "v2x", "key fob", "rkes", "wifi", "cellular", "ocpp"),
        "External connectivity / vehicle communication channels",
        ("Spoofing", "Information Disclosure", "Denial of Service"),
        "The text identifies a wireless or externally reachable communication interface.",
    ),
    MappingRule(
        "Back-end service",
        ("backend", "back-end", "server", "cloud", "api", "web application"),
        "Back-end servers",
        ("Spoofing", "Information Disclosure", "Elevation of Privilege"),
        "The text concerns a back-end or service-side attack surface.",
    ),
    MappingRule(
        "Identity and access",
        ("credential", "password", "authentication", "authorization", "privilege", "mfa"),
        "External connectivity / insufficient access controls",
        ("Spoofing", "Elevation of Privilege"),
        "The text contains identity, authentication, authorization, or privilege indicators.",
    ),
)


def _matched_keywords(text: str, keywords: Iterable[str]) -> tuple[str, ...]:
    normalized = text.casefold()
    return tuple(keyword for keyword in keywords if keyword.casefold() in normalized)


def estimate_severity(text: str) -> tuple[str, tuple[str, ...]]:
    """Return an explainable qualitative estimate, never a fabricated CVSS."""
    normalized = text.casefold()
    indicators = {
        "Critical": (
            "remote code execution",
            "rce",
            "arbitrary code",
            "command injection",
            "execute as root",
            "root command",
        ),
        "High": (
            "buffer overflow",
            "out-of-bounds",
            "authentication bypass",
            "denial of service",
            "dos",
            "crash",
            "memory corruption",
        ),
        "Medium": (
            "information disclosure",
            "replay",
            "weak encryption",
            "misconfiguration",
        ),
    }
    for severity, terms in indicators.items():
        matches = tuple(term for term in terms if term in normalized)
        if matches:
            return severity, matches
    return "Unassessed", ()


def map_threat_text(text: str) -> dict:
    """Map text with deterministic rules and return evidence for the result."""
    if not text or not text.strip():
        raise ValueError("Threat text must not be empty.")

    candidates = []
    for rule in MAPPING_RULES:
        matches = _matched_keywords(text, rule.keywords)
        if matches:
            candidates.append((len(matches), rule, matches))

    severity, severity_evidence = estimate_severity(text)
    if not candidates:
        return {
            "r155_category": "UNMAPPED — manual review required",
            "stride": ("Manual STRIDE review required",),
            "severity": severity,
            "confidence": "Low",
            "matched_keywords": (),
            "severity_evidence": severity_evidence,
            "rule": "No deterministic rule matched",
            "rationale": (
                "The POC does not force unknown text into an R155 category. "
                "A cybersecurity analyst must review the item."
            ),
        }

    candidates.sort(key=lambda candidate: candidate[0], reverse=True)
    score, rule, matches = candidates[0]
    confidence = "High" if score >= 2 else "Medium"
    return {
        "r155_category": rule.r155_category,
        "stride": rule.stride,
        "severity": severity,
        "confidence": confidence,
        "matched_keywords": matches,
        "severity_evidence": severity_evidence,
        "rule": rule.name,
        "rationale": rule.rationale,
    }


def render_global_dashboard(frame: pd.DataFrame) -> None:
    st.title("Automotive Threat Intelligence Dashboard")
    st.caption(DISCLAIMER)
    st.info(
        f"Curated snapshot as of {SNAPSHOT_DATE.isoformat()}. Scores from different "
        "CVSS versions are shown with their version and should not be treated as "
        "strictly interchangeable."
    )

    filtered_status = st.multiselect(
        "POC workflow status",
        sorted(frame["POC workflow status"].unique()),
        default=sorted(frame["POC workflow status"].unique()),
    )
    visible = frame[frame["POC workflow status"].isin(filtered_status)]

    col1, col2, col3 = st.columns(3)
    col1.metric("Snapshot records", len(visible))
    col2.metric("High/Critical records", int(visible["Severity"].isin(["High", "Critical"]).sum()))
    col3.metric("Pending POC review", int((visible["POC workflow status"] == "Review").sum()))

    fig = px.bar(
        visible,
        x="CVE",
        y="CVSS",
        color="Severity",
        hover_data=["Component", "CVSS version", "R155 analytical category"],
        category_orders={"Severity": ["Critical", "High", "Medium", "Low"]},
        title="Curated vulnerability scores",
    )
    st.plotly_chart(fig, width="stretch")

    st.subheader("Source-attributed vulnerability snapshot")
    st.dataframe(
        visible,
        width="stretch",
        hide_index=True,
        column_config={"Source": st.column_config.LinkColumn("Primary/public record")},
    )


def render_r155_matrix(frame: pd.DataFrame) -> None:
    st.title("UN R155 Annex 5 — analytical threat view")
    st.caption(DISCLAIMER)
    st.warning(
        "These are analyst-assigned POC categories, not official clause-level "
        "conformity decisions. ISO/SAE 21434 is referenced as a cybersecurity "
        "engineering process standard; licensed requirements are not reproduced."
    )

    matrix = (
        frame.groupby("R155 analytical category", as_index=False)
        .agg(Records=("CVE", "size"), Average_CVSS=("CVSS", "mean"))
        .sort_values("Records", ascending=False)
    )
    matrix["Average_CVSS"] = matrix["Average_CVSS"].round(2)

    col1, col2 = st.columns(2)
    with col1:
        figure = px.pie(
            matrix,
            values="Records",
            names="R155 analytical category",
            title="Snapshot records by analytical R155 category",
        )
        st.plotly_chart(figure, width="stretch")
    with col2:
        figure = px.bar(
            matrix,
            x="Average_CVSS",
            y="R155 analytical category",
            orientation="h",
            title="Average score by analytical category",
        )
        st.plotly_chart(figure, width="stretch")

    st.dataframe(matrix, width="stretch", hide_index=True)
    st.markdown(
        "Official regulatory reference: [UNECE UN Regulation No. 155]"
        "(https://unece.org/transport/documents/2021/03/standards/"
        "un-regulation-no-155-cyber-security-and-cyber-security)."
    )


def render_threat_mapper() -> None:
    st.title("Explainable Threat Mapper — deterministic POC")
    st.caption(DISCLAIMER)
    st.warning(
        "This module is a transparent keyword rules engine, not AI inference. "
        "Its result is an analyst triage suggestion and must not be presented as "
        "an official R155, ISO/SAE 21434, STRIDE, or CVSS assessment."
    )

    user_input = st.text_area(
        "Raw threat description or CVE text",
        height=180,
        placeholder=(
            "Example: A malformed UDS diagnostic request can trigger a buffer "
            "overflow and denial of service on an ECU connected to the CAN bus."
        ),
    )
    if st.button("Analyze and map", type="primary"):
        if not user_input.strip():
            st.warning("Enter a threat description before running the mapper.")
            return

        result = map_threat_text(user_input)
        col1, col2, col3 = st.columns(3)
        col1.metric("Estimated severity", result["severity"])
        col2.metric("Mapping confidence", result["confidence"])
        col3.metric("Rule", result["rule"])

        st.markdown(f"**Suggested R155 analytical category:** `{result['r155_category']}`")
        st.markdown(f"**Suggested STRIDE categories:** `{', '.join(result['stride'])}`")
        st.markdown(f"**Rationale:** {result['rationale']}")
        st.markdown(
            "**Matched mapping evidence:** "
            + (", ".join(f"`{item}`" for item in result["matched_keywords"]) or "none")
        )
        st.markdown(
            "**Severity evidence:** "
            + (", ".join(f"`{item}`" for item in result["severity_evidence"]) or "none")
        )
        if result["r155_category"].startswith("UNMAPPED"):
            st.error("No force-fit was applied. Manual analyst review is required.")


def main() -> None:
    st.set_page_config(
        page_title="Automotive Cyber Risk & Threat Modeling POC",
        layout="wide",
        page_icon="🛡️",
    )
    st.markdown(
        """
        <style>
        h1, h2, h3 { color: #173B57; }
        [data-testid="stMetric"] {
            border: 1px solid #d9e2e8;
            border-radius: 0.6rem;
            padding: 0.8rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    st.sidebar.title("Automotive Cyber Risk — POC")
    st.sidebar.markdown("Threat Modeling demonstrator — context Aumovio")
    st.sidebar.caption(f"Snapshot: {SNAPSHOT_DATE.isoformat()}")
    page = st.sidebar.radio(
        "Navigation",
        ("Global Dashboard", "UN R155 Threat Matrix", "Threat Mapper"),
    )

    frame = load_vulnerability_snapshot()
    if page == "Global Dashboard":
        render_global_dashboard(frame)
    elif page == "UN R155 Threat Matrix":
        render_r155_matrix(frame)
    else:
        render_threat_mapper()


if __name__ == "__main__":
    main()
