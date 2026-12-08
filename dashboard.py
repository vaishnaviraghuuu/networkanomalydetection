
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

BASE_DIR = Path(__file__).resolve().parent
RESULTS_FILE = BASE_DIR / "data" / "sensor_results.csv"

# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="NEXUS | Network Security",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------- CUSTOM DESIGN ----------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Inter:wght@400;500;600;700;800&display=swap');

.stApp {
    background: #080c12;
    color: #e8edf5;
    font-family: 'Inter', sans-serif;
}

header[data-testid="stHeader"] {
    background: rgba(8, 12, 18, 0.95);
}

[data-testid="stSidebar"] {
    background: #0c121b;
    border-right: 1px solid #1d2938;
}

[data-testid="stSidebar"] * {
    color: #cbd5e1;
}

.block-container {
    padding-top: 2.2rem;
    padding-bottom: 3rem;
    max-width: 1500px;
}

h1, h2, h3 {
    color: #f0f6fc !important;
    letter-spacing: -0.6px;
}

.eyebrow {
    color: #52f2a3;
    font-family: 'DM Mono', monospace;
    font-size: 11px;
    letter-spacing: 2px;
    text-transform: uppercase;
    margin-bottom: 10px;
}

.hero-title {
    font-size: 36px;
    font-weight: 800;
    letter-spacing: -1.5px;
    margin: 0;
    color: #f0f6fc;
}

.hero-subtitle {
    color: #8594a8;
    font-size: 14px;
    margin-top: 8px;
}

.status-pill {
    display: inline-block;
    padding: 7px 12px;
    border-radius: 20px;
    border: 1px solid #205b43;
    background: #10271f;
    color: #63f5ad;
    font-family: 'DM Mono', monospace;
    font-size: 11px;
    letter-spacing: 1px;
}

.metric-card {
    background: linear-gradient(145deg, #111b28, #0d141e);
    border: 1px solid #233144;
    border-radius: 15px;
    padding: 20px;
    min-height: 130px;
}

.metric-label {
    color: #91a1b5;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 1px;
}

.metric-value {
    color: #f0f6fc;
    font-size: 32px;
    font-weight: 800;
    margin-top: 12px;
    letter-spacing: -1px;
}

.metric-note {
    color: #6f8197;
    font-size: 11px;
    margin-top: 5px;
}

.section-title {
    font-size: 17px;
    font-weight: 700;
    color: #e8edf5;
    margin: 10px 0 4px 0;
}

.section-subtitle {
    color: #8190a5;
    font-size: 12px;
    margin-bottom: 16px;
}

.panel {
    background: #0e1520;
    border: 1px solid #202e40;
    border-radius: 14px;
    padding: 18px;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #243246;
    border-radius: 10px;
    overflow: hidden;
}

.stButton button {
    background: #52f2a3;
    color: #07120c;
    border: none;
    border-radius: 8px;
    font-weight: 700;
    padding: 9px 18px;
}

.stButton button:hover {
    background: #8bffc4;
    color: #07120c;
    border: none;
}

hr {
    border-color: #202e40;
}

.footer {
    color: #596b81;
    font-family: 'DM Mono', monospace;
    font-size: 10px;
    letter-spacing: 1px;
    text-align: center;
    padding-top: 30px;
}
</style>
""", unsafe_allow_html=True)


# ---------------- SIDEBAR ----------------

with st.sidebar:
    st.markdown(
        "<div class='eyebrow'>NEXUS / SECURITY</div>",
        unsafe_allow_html=True,
    )
    st.markdown("## 🛡️ NEXUS")
    st.caption("NETWORK INTELLIGENCE")

    st.divider()

    page = st.radio(
        "NAVIGATION",
        ["Overview", "Traffic & Alerts", "About the Model"],
        label_visibility="visible",
    )

    st.divider()

    st.markdown("**SENSOR STATUS**")
    st.markdown(
        "<span class='status-pill'>LOCAL SENSOR</span>",
        unsafe_allow_html=True,
    )
    st.caption(
        "This dashboard reads local sensor results. "
        "Cloud sensor connectivity is not configured yet."
    )

    st.divider()

    if st.button("↻ Refresh dashboard", use_container_width=True):
        st.rerun()

    st.caption("NEXUS • ML NETWORK MONITOR")


# ---------------- LOAD DATA ----------------

st.markdown(
    "<div class='eyebrow'>NETWORK THREAT INTELLIGENCE / 01</div>",
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="hero-title">Network Overview</div>
    <div class="hero-subtitle">
        Machine-learning-based monitoring of unusual network traffic.
    </div>
    """,
    unsafe_allow_html=True,
)

st.write("")

if not RESULTS_FILE.exists():
    st.markdown(
        """
        <div class="panel">
            <div class="eyebrow">AWAITING TELEMETRY</div>
            <h3>No sensor data received yet</h3>
            <p style="color:#91a1b5">
                Start your local sensor to populate this dashboard.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.code("python sensor.py", language="powershell")
    st.stop()

try:
    data = pd.read_csv(RESULTS_FILE)
except (OSError, pd.errors.ParserError) as error:
    st.error(f"Unable to read sensor results: {error}")
    st.stop()

if data.empty or "status" not in data.columns:
    st.info("No valid sensor results are available yet.")
    st.stop()

data.columns = [str(c).strip().lower() for c in data.columns]
data["status"] = data["status"].fillna("Unknown")

total = len(data)
unusual = int((data["status"] == "Unusual").sum())
normal = int((data["status"] == "Normal").sum())
unknown = total - unusual - normal
rate = (unusual / total * 100) if total else 0

if "observed_at" in data.columns:
    data["observed_at"] = pd.to_datetime(
        data["observed_at"], errors="coerce", utc=True
    )

# ---------------- OVERVIEW ----------------

if page == "Overview":
    st.write("")

    c1, c2, c3, c4 = st.columns(4)

    metrics = [
        (c1, "PACKETS ANALYSED", f"{total:,}", "Total recorded packets"),
        (c2, "NORMAL TRAFFIC", f"{normal:,}", "Classified as normal"),
        (c3, "FLAGGED PACKETS", f"{unusual:,}", "Marked as unusual"),
        (c4, "FLAG RATE", f"{rate:.1f}%", "Of recorded packets"),
    ]

    for column, label, value, note in metrics:
        with column:
            st.markdown(
                f"""
                <div class="metric-card">
                    <div class="metric-label">{label}</div>
                    <div class="metric-value">{value}</div>
                    <div class="metric-note">{note}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.write("")

    left, right = st.columns([1.65, 1])

    with left:
        st.markdown(
            "<div class='section-title'>Detection timeline</div>",
            unsafe_allow_html=True,
        )
        st.markdown(
            "<div class='section-subtitle'>Flagged packets grouped by minute (UTC)</div>",
            unsafe_allow_html=True,
        )

        if "observed_at" in data.columns:
            valid = data.dropna(subset=["observed_at"]).copy()

            if not valid.empty:
                timeline = (
                    valid.set_index("observed_at")
                    .resample("1min")["status"]
                    .apply(lambda x: (x == "Unusual").sum())
                    .reset_index(name="Flagged packets")
                )

                fig = px.area(
                    timeline,
                    x="observed_at",
                    y="Flagged packets",
                )
                fig.update_traces(
                    line=dict(color="#52f2a3", width=2),
                    fillcolor="rgba(82,242,163,0.10)",
                )
                fig.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(color="#9baabe", family="Inter"),
                    margin=dict(l=10, r=10, t=15, b=10),
                    height=300,
                    xaxis=dict(
                        title="Time (UTC)",
                        showgrid=False,
                        linecolor="#263548",
                    ),
                    yaxis=dict(
                        title="Flagged packets",
                        gridcolor="#1c2938",
                        rangemode="tozero",
                    ),
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Waiting for valid timestamps.")
        else:
            st.info("No timestamps found in the results.")

    with right:
        st.markdown(
            "<div class='section-title'>Traffic classification</div>",
            unsafe_allow_html=True,
        )
        st.markdown(
            "<div class='section-subtitle'>Distribution across recorded packets</div>",
            unsafe_allow_html=True,
        )

        pie = pd.DataFrame({
            "Classification": ["Normal", "Unusual", "Other"],
            "Packets": [normal, unusual, unknown],
        })
        pie = pie[pie["Packets"] > 0]

        if not pie.empty:
            fig = px.pie(
                pie,
                names="Classification",
                values="Packets",
                hole=0.72,
                color="Classification",
                color_discrete_map={
                    "Normal": "#52f2a3",
                    "Unusual": "#ff647c",
                    "Other": "#687a91",
                },
            )
            fig.update_traces(
                textposition="outside",
                textfont=dict(color="#dbe5f1"),
            )
            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font=dict(color="#9baabe", family="Inter"),
                margin=dict(l=10, r=10, t=15, b=10),
                height=300,
                showlegend=True,
                legend=dict(orientation="h", y=-0.08),
            )
            st.plotly_chart(fig, use_container_width=True)

    st.markdown("<hr>", unsafe_allow_html=True)

    st.markdown(
        "<div class='section-title'>Latest flagged packets</div>",
        unsafe_allow_html=True,
    )
    st.markdown(
        "<div class='section-subtitle'>Most recent results labelled unusual by the model</div>",
        unsafe_allow_html=True,
    )

    flagged = data[data["status"] == "Unusual"].copy()

    if "observed_at" in flagged.columns:
        flagged = flagged.sort_values(
            "observed_at", ascending=False, na_position="last"
        )

    display_columns = [
        column for column in [
            "observed_at",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "frame.len",
            "_ws.col.protocol",
            "anomaly_score",
            "status",
        ]
        if column in flagged.columns
    ]

    if not flagged.empty and display_columns:
        st.dataframe(
            flagged[display_columns].head(10),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.success("No packets have been flagged in the available results.")

# ---------------- TRAFFIC & ALERTS ----------------

elif page == "Traffic & Alerts":
    st.markdown("### Traffic & Alerts")
    st.caption("Filter and inspect the results generated by the sensor.")

    status_options = sorted(data["status"].astype(str).unique())
    selected = st.multiselect(
        "Classification",
        status_options,
        default=status_options,
    )

    filtered = data[data["status"].astype(str).isin(selected)].copy()

    if "observed_at" in filtered.columns:
        filtered = filtered.sort_values(
            "observed_at", ascending=False, na_position="last"
        )

    st.write(f"Showing **{len(filtered):,}** packets.")

    st.dataframe(
        filtered.tail(1000).iloc[::-1],
        use_container_width=True,
        hide_index=True,
    )

    csv_data = filtered.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download filtered results",
        data=csv_data,
        file_name="network_detection_results.csv",
        mime="text/csv",
    )

# ---------------- ABOUT THE MODEL ----------------

else:
    st.markdown("### About the model")
    st.write(
        "This prototype uses an Isolation Forest model to identify "
        "traffic patterns that differ from the baseline used for training."
    )

    st.markdown("""
    **What the classifications mean**

    - **Normal:** The model did not flag the packet as unusual.
    - **Unusual:** The model identified the packet as an outlier relative
      to the training data.

    **Important limitations**

    - Unusual traffic is not proof of a cyberattack.
    - Detection quality depends on the training data and chosen features.
    - This prototype has not been validated for production security use.
    - This version reads local CSV results and is not yet connected to
      remote sensors through a cloud database.
    """)

st.markdown(
    """
    <div class="footer">
        NEXUS NETWORK INTELLIGENCE · MACHINE LEARNING PROTOTYPE
        <br><br>
        ANOMALY FLAGS ARE INDICATORS FOR INVESTIGATION, NOT CONFIRMED ATTACKS
    </div>
    """,
    unsafe_allow_html=True,
)
