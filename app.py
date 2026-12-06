"""Streamlit security dashboard for PII Sentinel.

Launch with:
    streamlit run app.py
"""

from __future__ import annotations

import streamlit as st

from pii_sentinel.dashboard import (
    MAX_UPLOAD_BYTES,
    DashboardInputError,
    build_chart_counts,
    build_display_rows,
    decode_uploaded_txt,
    run_dashboard_scan,
    select_scan_input,
)


def main() -> None:
    """Render the PII Sentinel Streamlit dashboard."""
    st.set_page_config(
        page_title="PII Sentinel",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("PII SENTINEL")
    st.caption("Privacy-Focused PII Detection and Validation Engine")
    st.markdown(
        "Detects potential **Aadhaar**, **Credit Card**, **Email**, and "
        "**Indian Mobile** candidates, evaluates mathematical checksums "
        "(Verhoeff / Luhn), classifies privacy risk, and displays masked results only."
    )
    st.info(
        "**Privacy Notice:** Input is processed locally in memory within this "
        "running application. PII Sentinel does not intentionally persist, log, "
        "or transmit scan content to external services."
    )

    st.subheader("Scan Input")
    text_input = st.text_area(
        "Enter synthetic or sample text to scan",
        height=160,
        placeholder="Paste text here (or upload a UTF-8 .txt file below, not both)...",
    )
    uploaded_file = st.file_uploader(
        f"Optional UTF-8 .txt file upload (max {MAX_UPLOAD_BYTES // 1024} KB / 1 MB)",
        type=["txt"],
    )

    scan_clicked = st.button("Scan for PII", type="primary")

    if not scan_clicked:
        return

    try:
        uploaded_text: str | None = None
        if uploaded_file is not None:
            uploaded_text = decode_uploaded_txt(
                uploaded_file.name,
                uploaded_file.getvalue(),
            )
        scan_target = select_scan_input(text_input, uploaded_text)
        result = run_dashboard_scan(scan_target)
    except DashboardInputError as exc:
        st.warning(str(exc))
        return
    except Exception:
        st.error("An unexpected error occurred while scanning the input.")
        return

    summary = result.summary
    st.subheader("Scan Summary")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Total Findings", summary.total_findings)
    col2.metric("HIGH Risk", summary.high_risk_count)
    col3.metric("MEDIUM Risk", summary.medium_risk_count)
    col4.metric("Checksum Valid (Math Only)", summary.checksum_valid_count)

    cat1, cat2, cat3, cat4 = st.columns(4)
    cat1.metric("Aadhaar", summary.aadhaar_count)
    cat2.metric("Credit Card", summary.credit_card_count)
    cat3.metric("Email", summary.email_count)
    cat4.metric("Indian Mobile", summary.indian_mobile_count)

    st.subheader("Risk & Category Overview")
    risk_counts, type_counts = build_chart_counts(summary)
    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown("**Findings by Risk Level**")
        st.bar_chart(risk_counts)
    with chart_col2:
        st.markdown("**Findings by PII Type**")
        st.bar_chart(type_counts)

    st.subheader("Sanitized Findings")
    st.caption(
        "Note: For Aadhaar and credit-card candidates, checksum validity "
        "indicates mathematical consistency only and does not prove genuine "
        "issuance, active status, or ownership."
    )
    if not result.safe_findings:
        st.success("No PII candidates detected.")
    else:
        st.dataframe(
            build_display_rows(result.safe_findings),
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Download Sanitized Reports")
    dl_col1, dl_col2 = st.columns(2)
    with dl_col1:
        st.download_button(
            label="Download JSON Report",
            data=result.json_report,
            file_name="pii_sentinel_report.json",
            mime="application/json",
        )
    with dl_col2:
        st.download_button(
            label="Download CSV Report",
            data=result.csv_report,
            file_name="pii_sentinel_report.csv",
            mime="text/csv",
        )


if __name__ == "__main__":
    main()
