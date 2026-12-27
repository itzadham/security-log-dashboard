from dataclasses import asdict
from pathlib import Path
import pandas as pd
import streamlit as st
from analyzer import parse_logs, detect_alerts

st.set_page_config(page_title="Security Log Dashboard", page_icon="🔐", layout="wide")
st.title("Security Log Dashboard")
st.caption("SSH authentication monitoring | Portfolio demonstration")
st.sidebar.header("Analysis settings")
threshold = st.sidebar.slider("Failed login threshold", 2, 20, 5)
window = st.sidebar.slider("Time window (minutes)", 1, 30, 5)
uploaded = st.sidebar.file_uploader("Upload ISO timestamp SSH logs", type=["log", "txt"])
sample = Path(__file__).parent / "data" / "sample_auth.log"
if uploaded is not None:
    if uploaded.size > 5_000_000:
        st.error("Please upload a file smaller than 5 MB.")
        st.stop()
    lines = uploaded.getvalue().decode("utf-8", errors="replace").splitlines()
    st.caption("Source: uploaded file")
else:
    lines = sample.read_text().splitlines()
    st.caption("Source: synthetic demonstration logs")
events, skipped = parse_logs(lines)
if not events:
    st.warning("No supported events found. Use ISO 8601 timestamps with a timezone and OpenSSH password log entries.")
    st.stop()
alerts = detect_alerts(events, threshold, window)
a, b, c, d = st.columns(4)
a.metric("Login events", len(events))
b.metric("Failed logins", sum(e.status == "Failed" for e in events))
c.metric("Source IPs", len({e.ip for e in events}))
d.metric("Alerts", len(alerts))
if skipped:
    st.info(f"Skipped {skipped} unsupported or invalid lines.")
frame = pd.DataFrame([asdict(e) for e in events])
frame["time"] = pd.to_datetime(frame["time"], utc=True)
st.subheader("Authentication activity")
timeline = frame.assign(minute=frame.time.dt.floor("min")).groupby(["minute", "status"]).size().unstack(fill_value=0)
st.line_chart(timeline)
left, right = st.columns(2)
with left:
    st.subheader("Failed logins by source")
    failed = frame[frame.status == "Failed"].groupby("ip").size().sort_values(ascending=False).head(10)
    if len(failed):
        st.bar_chart(failed)
    else:
        st.write("No failed logins.")
with right:
    st.subheader("Alert summary")
    if alerts:
        st.bar_chart(pd.Series([a.severity for a in alerts]).value_counts())
    else:
        st.write("No alerts at the current threshold.")
st.subheader("Security alerts")
if alerts:
    alert_frame = pd.DataFrame([asdict(a) for a in alerts])
    st.dataframe(alert_frame, use_container_width=True, hide_index=True)
    st.download_button("Download alert report (CSV)", alert_frame.to_csv(index=False).encode(), "security_alerts.csv", "text/csv")
else:
    st.write("No suspicious patterns detected by the configured rules.")
with st.expander("Parsed events"):
    st.dataframe(frame, use_container_width=True, hide_index=True)
st.caption("Rule-based indicators require investigation. A flagged IP does not establish compromise.")
