import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import subprocess
import ipaddress
import tempfile
import os
from collections import Counter
from datetime import datetime
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6

API = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="SHADOW | Cyber Intelligence",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.stApp {background:#080d18;color:#e6edf7;}
[data-testid="stSidebar"] {background:#0d1525;border-right:1px solid #24334d;}
.block-container {padding-top:1.5rem;max-width:1600px;}
h1,h2,h3 {color:#eaf2ff;}
.metric-card {
 background:linear-gradient(135deg,#111d31,#101827);
 border:1px solid #263b58;border-radius:13px;
 padding:19px 20px;margin-bottom:10px;
}
.metric-label {font-size:12px;color:#91a5c2;text-transform:uppercase;letter-spacing:1px;}
.metric-value {font-size:30px;font-weight:750;color:#f1f6ff;margin-top:7px;}
.metric-sub {font-size:12px;color:#7188a8;margin-top:5px;}
.section {border-bottom:1px solid #26354b;padding-bottom:8px;margin:20px 0 15px;}
.stButton>button {border-radius:8px;border:1px solid #31547a;background:#142944;color:white;}
.stButton>button:hover {border-color:#55b7ff;color:#70c7ff;}
div[data-testid="stFileUploader"] {background:#101a2b;border:1px dashed #355274;border-radius:12px;padding:12px;}
</style>
""", unsafe_allow_html=True)


def api_get(path):
    try:
        r = requests.get(API + path, timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None


def metric(label, value, sub=""):
    st.markdown(f"""
    <div class="metric-card">
      <div class="metric-label">{label}</div>
      <div class="metric-value">{value}</div>
      <div class="metric-sub">{sub}</div>
    </div>
    """, unsafe_allow_html=True)


def section(title):
    st.markdown(f'<div class="section"><h3>{title}</h3></div>', unsafe_allow_html=True)


def records(data):
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "items", "results", "entities", "events", "cases"):
            if isinstance(data.get(key), list):
                return data[key]
    return []


def analyze_pcap(upload):
    if upload.size > 100 * 1024 * 1024:
        raise ValueError("PCAP limit is 100 MB.")

    totals = {"packets": 0, "bytes": 0}
    protocols = Counter()
    sources = Counter()
    destinations = Counter()
    ports = Counter()
    timeline = Counter()
    alerts = []

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            tmp.write(upload.getvalue())
            tmp_path = tmp.name

        with PcapReader(tmp_path) as reader:
            for i, pkt in enumerate(reader):
                if i >= 100000:
                    alerts.append("Analysis capped at 100,000 packets.")
                    break

                totals["packets"] += 1
                size = len(pkt)
                totals["bytes"] += size

                try:
                    timestamp = datetime.fromtimestamp(float(pkt.time))
                    timeline[timestamp.strftime("%H:%M")] += 1
                except Exception:
                    pass

                src = dst = None
                if IP in pkt:
                    src, dst = pkt[IP].src, pkt[IP].dst
                elif IPv6 in pkt:
                    src, dst = pkt[IPv6].src, pkt[IPv6].dst

                if src:
                    sources[src] += 1
                    destinations[dst] += 1

                if TCP in pkt:
                    protocols["TCP"] += 1
                    ports[pkt[TCP].dport] += 1
                elif UDP in pkt:
                    protocols["UDP"] += 1
                    ports[pkt[UDP].dport] += 1
                elif ICMP in pkt:
                    protocols["ICMP"] += 1
                else:
                    protocols["Other"] += 1

        if totals["packets"] == 0:
            alerts.append("No packets were found in this capture.")

        if totals["packets"] > 0:
            if totals["packets"] >= 50000:
                alerts.append("Large capture: review packet volume and context.")
            if totals["bytes"] / totals["packets"] > 1400:
                alerts.append("High average packet size. Review the traffic context.")

        for ip, count in sources.most_common(5):
            if count >= 100:
                alerts.append(f"High packet count from {ip}: {count} packets.")

        return {
            "totals": totals,
            "protocols": protocols,
            "sources": sources,
            "destinations": destinations,
            "ports": ports,
            "timeline": timeline,
            "alerts": alerts
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)


# Sidebar
st.sidebar.markdown("# ◈ SHADOW")
st.sidebar.caption("CYBER INTELLIGENCE PLATFORM")
st.sidebar.markdown("---")

page = st.sidebar.radio("NAVIGATION", [
    "Command Centre",
    "Traffic Analyzer",
    "Nmap Scanner",
    "Wireshark",
    "Alerts Centre",
    "Entity Intelligence",
    "Network Analysis",
    "Cases & Reports"
])

st.sidebar.markdown("---")
health = api_get("/health")
if health:
    st.sidebar.success("BACKEND ONLINE")
else:
    st.sidebar.error("BACKEND OFFLINE")
st.sidebar.caption("SHADOW V3 • LOCAL INSTANCE")


# Shared capture state
if "capture" not in st.session_state:
    st.session_state.capture = None
if "nmap_results" not in st.session_state:
    st.session_state.nmap_results = None


# COMMAND CENTRE
if page == "Command Centre":
    st.title("◈ SHADOW Command Centre")
    st.caption("Cyber intelligence • Network visibility • Investigation workspace")

    dash = api_get("/api/dashboard") or {}
    entities = records(api_get("/api/entities") or [])
    events = records(api_get("/api/events") or [])
    cases = records(api_get("/api/cases") or [])

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        metric("Entities", len(entities), "Database records")
    with c2:
        metric("Events", len(events), "Recorded events")
    with c3:
        metric("Investigation cases", len(cases), "Tracked cases")
    with c4:
        metric("Capture packets",
               f'{st.session_state.capture["totals"]["packets"]:,}' if st.session_state.capture else "—",
               "Upload a PCAP to analyze")

    section("SYSTEM OVERVIEW")
    col1, col2 = st.columns([1.4, 1])
    with col1:
        st.markdown("### Intelligence workspace")
        st.write("Analyze network captures, review network discovery results, and investigate entity relationships.")
        st.info("Traffic and alert metrics appear after you load an actual capture file.")
    with col2:
        st.markdown("### Available tools")
        for name, available in [
            ("Nmap", subprocess.run(["bash", "-lc", "command -v nmap"], capture_output=True).returncode == 0),
            ("TShark", subprocess.run(["bash", "-lc", "command -v tshark"], capture_output=True).returncode == 0),
            ("Wireshark", subprocess.run(["bash", "-lc", "command -v wireshark"], capture_output=True).returncode == 0)
        ]:
            st.write(("🟢 " if available else "🔴 ") + name)

    section("RECENT EVENTS")
    if events:
        st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)
    else:
        st.caption("No event records available.")


# TRAFFIC ANALYZER
elif page == "Traffic Analyzer":
    st.title("◈ Traffic Analyzer")
    st.caption("Analyze packet captures using Scapy. No traffic is fabricated.")

    upload = st.file_uploader("Upload PCAP / PCAPNG", type=["pcap", "pcapng"])

    if upload and st.button("ANALYZE CAPTURE", type="primary"):
        with st.spinner("Reading packets..."):
            try:
                st.session_state.capture = analyze_pcap(upload)
                st.success("Capture analysis completed.")
            except Exception as e:
                st.error(f"Could not analyze capture: {e}")

    data = st.session_state.capture
    if data:
        total = data["totals"]
        a, b, c, d = st.columns(4)
        with a:
            metric("Total packets", f'{total["packets"]:,}')
        with b:
            metric("Total traffic", f'{total["bytes"] / 1024:.2f} KB')
        with c:
            metric("Source IPs", len(data["sources"]))
        with d:
            metric("Rule-based indicators", len(data["alerts"]))

        section("PROTOCOL DISTRIBUTION")
        if data["protocols"]:
            df = pd.DataFrame(data["protocols"].items(), columns=["Protocol", "Packets"])
            fig = px.pie(df, names="Protocol", values="Packets", hole=0.55,
                         template="plotly_dark")
            st.plotly_chart(fig, use_container_width=True)

        left, right = st.columns(2)
        with left:
            section("TOP SOURCE IPs")
            src_df = pd.DataFrame(data["sources"].most_common(10), columns=["Source IP", "Packets"])
            st.dataframe(src_df, use_container_width=True, hide_index=True)
        with right:
            section("TOP DESTINATION IPs")
            dst_df = pd.DataFrame(data["destinations"].most_common(10), columns=["Destination IP", "Packets"])
            st.dataframe(dst_df, use_container_width=True, hide_index=True)

        section("TRAFFIC TIMELINE")
        if data["timeline"]:
            tdf = pd.DataFrame(data["timeline"].items(), columns=["Time", "Packets"])
            st.plotly_chart(px.bar(tdf, x="Time", y="Packets", template="plotly_dark"),
                            use_container_width=True)

        section("DESTINATION PORTS")
        port_df = pd.DataFrame(data["ports"].most_common(10), columns=["Destination Port", "Packets"])
        st.dataframe(port_df, use_container_width=True, hide_index=True)

        st.caption("A port or traffic volume alone does not establish malicious activity.")
    else:
        st.info("Upload a PCAP or PCAPNG file to see real packet statistics.")


# NMAP SCANNER
elif page == "Nmap Scanner":
    st.title("◈ Network Discovery")
    st.caption("Nmap host discovery for private networks you own or are authorized to assess.")

    st.warning("Only scan your own lab or a network for which you have explicit permission.")

    target = st.text_input("Private IP or CIDR", placeholder="Example: 192.168.1.0/24")

    if st.button("START HOST DISCOVERY", type="primary"):
        try:
            net = ipaddress.ip_network(target.strip(), strict=False)
            if not net.is_private:
                st.error("Only private IP ranges are allowed.")
            elif net.num_addresses > 256:
                st.error("Range too large. Use a private subnet containing at most 256 addresses.")
            else:
                with st.spinner("Running limited Nmap host discovery..."):
                    result = subprocess.run(
                        ["nmap", "-sn", "-T3", "--max-retries", "1",
                         "--host-timeout", "10s", str(net)],
                        capture_output=True, text=True, timeout=90
                    )
                st.session_state.nmap_results = result.stdout
                if result.returncode == 0:
                    st.success("Discovery finished.")
                else:
                    st.error(result.stderr or "Nmap returned an error.")
        except ValueError:
            st.error("Enter a valid IP address or CIDR range.")
        except subprocess.TimeoutExpired:
            st.error("Scan timed out.")
        except Exception as e:
            st.error(str(e))

    if st.session_state.nmap_results:
        section("DISCOVERY RESULTS")
        st.code(st.session_state.nmap_results)


# WIRESHARK
elif page == "Wireshark":
    st.title("◈ Wireshark Integration")
    st.caption("Open a local packet capture in Wireshark or inspect it with TShark.")

    wireshark_ok = subprocess.run(["bash", "-lc", "command -v wireshark"],
                                  capture_output=True).returncode == 0
    tshark_ok = subprocess.run(["bash", "-lc", "command -v tshark"],
                               capture_output=True).returncode == 0

    st.write("Wireshark GUI:", "🟢 Available" if wireshark_ok else "🔴 Missing")
    st.write("TShark CLI:", "🟢 Available" if tshark_ok else "🔴 Missing")

    capture_file = st.file_uploader("Choose a local PCAP for Wireshark", type=["pcap", "pcapng"], key="wireshark_file")

    if capture_file and st.button("OPEN IN WIRESHARK"):
        if not wireshark_ok:
            st.error("Wireshark GUI is not installed.")
        else:
            path = os.path.join(tempfile.gettempdir(), capture_file.name)
            with open(path, "wb") as f:
                f.write(capture_file.getvalue())
            try:
                subprocess.Popen(["wireshark", path],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                st.success("Wireshark launched with the selected capture.")
            except Exception as e:
                st.error(str(e))

    st.info("You can also use the Traffic Analyzer page to inspect PCAP files inside SHADOW.")


# ALERTS
elif page == "Alerts Centre":
    st.title("◈ Alerts Centre")
    st.caption("Rule-based indicators generated from the currently loaded capture.")

    data = st.session_state.capture
    if not data:
        st.info("Load a PCAP in Traffic Analyzer to generate capture-based indicators.")
    else:
        alerts = data["alerts"]
        if not alerts:
            st.success("No configured indicators were triggered in this capture.")
        else:
            for i, alert in enumerate(alerts, 1):
                st.warning(f"INDICATOR {i:02d}  •  {alert}")

        st.caption("These are preliminary indicators, not proof of an attack or wrongdoing. Human review is required.")


# ENTITY INTELLIGENCE
elif page == "Entity Intelligence":
    st.title("◈ Entity Intelligence")
    data = records(api_get("/api/entities") or [])
    if data:
        st.dataframe(pd.DataFrame(data), use_container_width=True, hide_index=True)
    else:
        st.info("Backend unavailable or no entity records found.")

    with st.expander("Add entity"):
        with st.form("entity_form"):
            name = st.text_input("Name")
            category = st.text_input("Category", value="Unknown")
            risk = st.selectbox("Risk", ["Low", "Medium", "High"])
            description = st.text_area("Description")
            submitted = st.form_submit_button("Save entity")
            if submitted:
                try:
                    r = requests.post(API + "/api/entities", json={
                        "name": name, "category": category,
                        "risk": risk, "description": description
                    }, timeout=5)
                    if r.ok:
                        st.success("Entity saved. Refresh the page.")
                    else:
                        st.error(r.text)
                except Exception as e:
                    st.error(str(e))


# NETWORK ANALYSIS
elif page == "Network Analysis":
    st.title("◈ Network Analysis")
    network = api_get("/api/network")
    communities = api_get("/api/communities")
    anomalies = api_get("/api/anomalies")

    if network:
        st.markdown("### Network graph data")
        st.json(network)
    else:
        st.info("Network endpoint unavailable.")

    section("COMMUNITY DETECTION")
    if communities:
        st.json(communities)
    else:
        st.caption("No community data available.")

    section("ANOMALY REVIEW")
    if anomalies:
        st.json(anomalies)
    else:
        st.caption("No anomaly data available.")


# CASES & REPORTS
elif page == "Cases & Reports":
    st.title("◈ Cases & Reports")
    cases = records(api_get("/api/cases") or [])
    if cases:
        st.dataframe(pd.DataFrame(cases), use_container_width=True, hide_index=True)
    else:
        st.info("No cases found or backend unavailable.")

    with st.expander("Create investigation case"):
        with st.form("case_form"):
            title = st.text_input("Case title")
            priority = st.selectbox("Priority", ["Low", "Medium", "High", "Critical"])
            notes = st.text_area("Investigation notes")
            submitted = st.form_submit_button("Create case")
            if submitted:
                try:
                    r = requests.post(API + "/api/cases", json={
                        "title": title, "priority": priority,
                        "notes": notes, "status": "Open"
                    }, timeout=5)
                    if r.ok:
                        st.success("Case created. Refresh the page.")
                    else:
                        st.error(r.text)
                except Exception as e:
                    st.error(str(e))

    section("BACKEND REPORT DATA")
    report = api_get("/api/reports")
    if report:
        st.json(report)
        st.download_button("Download report JSON",
                           data=pd.Series(report).to_json(indent=2),
                           file_name="shadow_report.json",
                           mime="application/json")
    else:
        st.caption("Report endpoint unavailable.")
