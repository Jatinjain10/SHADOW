import io
import os
import json
import ipaddress
import shutil
import subprocess
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

API = "http://127.0.0.1:8000"
APP_VERSION = "FINAL WORKSTATION"
PCAP_MAX_BYTES = 100 * 1024 * 1024
PCAP_MAX_PACKETS = 100000

st.set_page_config(
    page_title="SHADOW | Cyber Intelligence Workstation",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded"
)

# --------------------------- VISUAL SYSTEM ---------------------------

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600&family=Inter:wght@400;500;600;700;800&display=swap');
:root { color-scheme: dark; }
html, body, [class*="css"] { font-family: Inter, sans-serif; }
.stApp {
  background:
    radial-gradient(ellipse at 15% 0%, rgba(0,180,160,.10), transparent 32%),
    radial-gradient(ellipse at 95% 10%, rgba(40,120,255,.10), transparent 30%),
    #070b13;
  color: #e8f0fa;
}
[data-testid="stSidebar"] {
  background: linear-gradient(180deg,#0c1422 0%,#080e18 100%);
  border-right: 1px solid #1e3447;
}
[data-testid="stSidebar"] > div:first-child { padding-top: 1.2rem; }
.block-container { max-width: 1600px; padding-top: 1.5rem; padding-bottom: 3rem; }
h1,h2,h3,h4 { color: #eff7ff !important; letter-spacing: -.02em; }
p, label, .stCaption { color: #a9b9cc; }
code, pre { font-family: "IBM Plex Mono", monospace !important; }
[data-testid="stMetric"] {
  background: linear-gradient(145deg,rgba(17,32,49,.96),rgba(10,19,31,.96));
  border: 1px solid #234057; border-radius: 13px; padding: 15px 17px;
}
[data-testid="stMetricLabel"] { color: #8fa9bd !important; font-size: .78rem; }
[data-testid="stMetricValue"] { color: #57e0c1 !important; font-weight: 800; }
.stButton > button, .stDownloadButton > button, .stFormSubmitButton > button {
  background: linear-gradient(135deg,#123d4a,#145b61);
  color: #eafffb; border: 1px solid #287f83; border-radius: 9px;
  min-height: 2.55rem; font-weight: 700; letter-spacing: .02em;
  transition: all .15s ease;
}
.stButton > button:hover, .stDownloadButton > button:hover,
.stFormSubmitButton > button:hover {
  background: linear-gradient(135deg,#176071,#168b83);
  border-color: #55e2ca; color: white; transform: translateY(-1px);
}
.stTextInput input, .stTextArea textarea, .stSelectbox div[data-baseweb="select"] > div {
  background: #0d1827 !important; border-color: #29435a !important; color: #e9f4ff !important;
}
[data-testid="stDataFrame"], [data-testid="stTable"] {
  border: 1px solid #20384e; border-radius: 10px; overflow: hidden;
}
hr { border-color: #1d3449 !important; }
.shadow-brand {
  font-family: "IBM Plex Mono", monospace; font-size: 1.55rem; font-weight: 600;
  letter-spacing: .16em; color: #5ce4cb; text-shadow: 0 0 18px rgba(40,220,190,.25);
}
.shadow-kicker { font: 600 .68rem "IBM Plex Mono",monospace; letter-spacing: .18em; color:#5da9bb; }
.shadow-panel {
  background: linear-gradient(145deg,rgba(16,30,47,.96),rgba(9,18,30,.96));
  border: 1px solid #234057; border-radius: 14px; padding: 17px 19px; margin: 6px 0 14px;
}
.shadow-nav-label { color:#63849a; font:600 .65rem "IBM Plex Mono",monospace; letter-spacing:.18em; margin: 12px 0 7px; }
div[data-testid="stAlert"] { border-radius: 10px; }
</style>
""", unsafe_allow_html=True)


# --------------------------- HELPERS ---------------------------

def api_get(path, default=None):
    try:
        response = requests.get(API + path, timeout=4)
        response.raise_for_status()
        return response.json()
    except Exception:
        return default

def api_post(path, payload):
    try:
        response = requests.post(API + path, json=payload, timeout=6)
        response.raise_for_status()
        return response.json()
    except Exception as exc:
        st.error(f"Backend request failed: {exc}")
        return None

def api_delete(path):
    try:
        response = requests.delete(API + path, timeout=6)
        response.raise_for_status()
        return response.json()
    except Exception as exc:
        st.error(f"Backend request failed: {exc}")
        return None

def page_header(title, subtitle):
    st.markdown('<div class="shadow-kicker">SHADOW / CYBER INTELLIGENCE WORKSTATION</div>', unsafe_allow_html=True)
    st.title(title)
    st.caption(subtitle)
    st.divider()

def section(title):
    st.markdown(f'<div class="shadow-kicker" style="margin:18px 0 9px">{title}</div>', unsafe_allow_html=True)

def metric_card(label, value, help_text=""):
    st.metric(label, value, help=help_text or None)

def records(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("data", "items", "results", "entities", "events", "cases"):
            if isinstance(value.get(key), list):
                return value[key]
    return []

def command_exists(name):
    return shutil.which(name) is not None

def make_pdf(report):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=38, leftMargin=38)
    styles = getSampleStyleSheet()
    story = [
        Paragraph("SHADOW — Cyber Intelligence Report", styles["Title"]),
        Paragraph("Generated: " + datetime.now().strftime("%d %B %Y, %H:%M:%S"), styles["Normal"]),
        Spacer(1, 16),
        Paragraph("Executive Summary", styles["Heading2"])
    ]
    dash = report.get("dashboard", {})
    summary = [["Metric", "Value"]] + [
        [key.replace("_", " ").title(), str(value)]
        for key, value in dash.items() if not isinstance(value, (dict, list))
    ]
    table = Table(summary, colWidths=[250, 180], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#123b4c")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),
        ("GRID",(0,0),(-1,-1),.4,colors.grey),
        ("PADDING",(0,0),(-1,-1),7)
    ]))
    story.extend([table, Spacer(1, 14), Paragraph("Entities", styles["Heading2"])])
    entity_rows = [["ID", "Name", "Category", "Dataset label"]]
    for item in report.get("entities", []):
        entity_rows.append([str(item.get("id","")), str(item.get("name","")),
                            str(item.get("category","")), str(item.get("risk",""))])
    if len(entity_rows) > 1:
        t = Table(entity_rows, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#123b4c")),
            ("TEXTCOLOR",(0,0),(-1,0),colors.white),
            ("GRID",(0,0),(-1,-1),.35,colors.grey),
            ("FONTSIZE",(0,0),(-1,-1),8), ("PADDING",(0,0),(-1,-1),5)
        ]))
        story.append(t)
    story.extend([
        Spacer(1, 14),
        Paragraph("Interpretation note", styles["Heading2"]),
        Paragraph("This report may contain synthetic demonstration data and rule-based indicators. "
                  "Connectivity, port exposure, traffic volume, and heuristic alerts are not proof "
                  "of malicious activity. Validate findings independently.", styles["Normal"])
    ])
    doc.build(story)
    return buffer.getvalue()

def analyze_pcap(upload):
    if upload.size > PCAP_MAX_BYTES:
        raise ValueError("Capture exceeds the 100 MB safety limit.")
    tmp_path = None
    packets = 0
    byte_count = 0
    protocols, sources, destinations, ports, timeline = Counter(), Counter(), Counter(), Counter(), Counter()
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=Path(upload.name).suffix or ".pcap") as temp:
            temp.write(upload.getvalue())
            tmp_path = temp.name
        with PcapReader(tmp_path) as reader:
            for packet in reader:
                if packets >= PCAP_MAX_PACKETS:
                    break
                packets += 1
                byte_count += len(packet)
                try:
                    timeline[datetime.fromtimestamp(float(packet.time)).strftime("%H:%M")] += 1
                except Exception:
                    pass
                src = dst = None
                if IP in packet:
                    src, dst = packet[IP].src, packet[IP].dst
                elif IPv6 in packet:
                    src, dst = packet[IPv6].src, packet[IPv6].dst
                if src:
                    sources[src] += 1
                    destinations[dst] += 1
                if TCP in packet:
                    protocols["TCP"] += 1
                    ports[int(packet[TCP].dport)] += 1
                elif UDP in packet:
                    protocols["UDP"] += 1
                    ports[int(packet[UDP].dport)] += 1
                elif ICMP in packet:
                    protocols["ICMP"] += 1
                else:
                    protocols["Other"] += 1

        indicators = []
        if packets == 0:
            indicators.append({"type":"CAPTURE","severity":"INFO","detail":"No packets found in this capture."})
        if packets >= PCAP_MAX_PACKETS:
            indicators.append({"type":"LIMIT","severity":"INFO","detail":f"Analysis capped at {PCAP_MAX_PACKETS:,} packets."})
        if packets and byte_count / packets > 1400:
            indicators.append({"type":"PACKET SIZE","severity":"REVIEW","detail":"Average packet size is above 1,400 bytes; inspect capture context."})
        for address, count in sources.most_common(10):
            if count >= 1000:
                indicators.append({"type":"SOURCE VOLUME","severity":"REVIEW","detail":f"{address} appears as source in {count:,} packets."})
        for port, count in ports.most_common(10):
            if count >= 1000:
                indicators.append({"type":"DESTINATION PORT","severity":"REVIEW","detail":f"Destination port {port} appears {count:,} times."})

        return {
            "filename": upload.name,
            "packets": packets,
            "bytes": byte_count,
            "protocols": protocols,
            "sources": sources,
            "destinations": destinations,
            "ports": ports,
            "timeline": timeline,
            "indicators": indicators
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)

def private_ipv4_target(raw):
    try:
        net = ipaddress.ip_network(raw.strip(), strict=False)
    except ValueError:
        raise ValueError("Enter a valid IPv4 address or CIDR, for example 192.168.1.10 or 192.168.1.0/24.")
    if net.version != 4:
        raise ValueError("This workstation currently accepts IPv4 targets only.")
    allowed = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8")
    ]
    if not any(net.subnet_of(block) for block in allowed):
        raise ValueError("For safety, SHADOW accepts only private RFC1918 or loopback targets.")
    return net

def nmap_profiles():
    return {
        "Host discovery (ping scan)": ["-sn", "-T3", "--max-retries", "1"],
        "Quick TCP scan (top 100)": ["-sT", "-T3", "--top-ports", "100", "--max-retries", "1"],
        "Common ports scan": ["-sT", "-T3", "-p", "21,22,23,25,53,80,110,139,143,443,445,3389,8080", "--max-retries", "1"],
        "Service detection (top 100)": ["-sT", "-sV", "--version-light", "-T3", "--top-ports", "100", "--max-retries", "1"]
    }

def parse_ports(raw):
    value = raw.strip()
    if not value or not all(ch in "0123456789,-" for ch in value):
        raise ValueError("Ports must use numeric values and commas/ranges, e.g. 22,80,443 or 1-100.")
    if value.startswith(",") or value.endswith(",") or ",," in value:
        raise ValueError("Invalid port list.")
    count = 0
    for part in value.split(","):
        if "-" in part:
            bits = part.split("-")
            if len(bits) != 2:
                raise ValueError("Invalid port range.")
            start, end = map(int, bits)
            if not (1 <= start <= end <= 65535):
                raise ValueError("Port ranges must be between 1 and 65535.")
            count += end - start + 1
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError("Ports must be between 1 and 65535.")
            count += 1
    if count > 1000:
        raise ValueError("Limit custom scans to 1,000 ports at a time.")
    return value


# --------------------------- NAVIGATION ---------------------------

if "shadow_page" not in st.session_state:
    st.session_state.shadow_page = "Command Centre"
if "capture_data" not in st.session_state:
    st.session_state.capture_data = None
if "nmap_output" not in st.session_state:
    st.session_state.nmap_output = ""
if "nmap_command" not in st.session_state:
    st.session_state.nmap_command = ""

pages = [
    ("Command Centre", "⌂", "COMMAND"),
    ("Network Explorer", "◎", "INTELLIGENCE"),
    ("Entity Intelligence", "◇", "INTELLIGENCE"),
    ("Community Detection", "▦", "INTELLIGENCE"),
    ("Anomaly Detection", "△", "INTELLIGENCE"),
    ("Timeline Analysis", "◷", "INTELLIGENCE"),
    ("Investigation Board", "▣", "INVESTIGATION"),
    ("Reports", "▤", "INVESTIGATION"),
    ("Data Management", "⚙", "INVESTIGATION"),
    ("Traffic Analyzer", "⌁", "NETWORK SECURITY"),
    ("Nmap Workstation", "⌖", "NETWORK SECURITY"),
    ("Wireshark Workstation", "◉", "NETWORK SECURITY"),
    ("Alerts Centre", "⚑", "NETWORK SECURITY")
]

health = api_get("/health")
with st.sidebar:
    st.markdown('<div class="shadow-brand">◈ SHADOW</div>', unsafe_allow_html=True)
    st.caption("CYBER INTELLIGENCE WORKSTATION")
    st.markdown("---")
    last_group = None
    for page_name, icon, group in pages:
        if group != last_group:
            st.markdown(f'<div class="shadow-nav-label">{group}</div>', unsafe_allow_html=True)
            last_group = group
        if st.button(f"{icon}   {page_name}", key=f"nav_{page_name}", use_container_width=True,
                     type="primary" if st.session_state.shadow_page == page_name else "secondary"):
            st.session_state.shadow_page = page_name
            st.rerun()
    st.markdown("---")
    if health:
        st.success("● BACKEND ONLINE")
    else:
        st.error("● BACKEND OFFLINE")
    st.caption("LOCAL INSTANCE • " + APP_VERSION)
    st.caption("Use scans only on systems you own or are authorized to assess.")

page = st.session_state.shadow_page

# Pull existing backend data once per Streamlit rerun.
dashboard = api_get("/api/dashboard", {}) or {}
entities = records(api_get("/api/entities", []))
connections = records(api_get("/api/connections", []))
network = api_get("/api/network", {"nodes": [], "edges": []}) or {"nodes": [], "edges": []}
communities = records(api_get("/api/communities", []))
anomalies = records(api_get("/api/anomalies", []))
events = records(api_get("/api/events", []))
cases = records(api_get("/api/cases", []))


# --------------------------- COMMAND CENTRE ---------------------------

if page == "Command Centre":
    page_header("Command Centre", "System status, investigation metrics and network visibility")
    if not health:
        st.error("Backend is offline. Start the FastAPI service using ./start.sh.")
    a,b,c,d,e = st.columns(5)
    a.metric("Entities", dashboard.get("entities", len(entities)))
    b.metric("Connections", dashboard.get("connections", len(connections)))
    c.metric("Communities", dashboard.get("communities", len(communities)))
    d.metric("Open cases", dashboard.get("open_cases", sum(x.get("status") == "Open" for x in cases)))
    e.metric("Events", dashboard.get("events", len(events)))
    section("NETWORK INTELLIGENCE")
    left, right = st.columns([1.65, 1])
    with left:
        graph = nx.Graph()
        for node in network.get("nodes", []):
            graph.add_node(node["id"], **node)
        for edge in network.get("edges", []):
            graph.add_edge(edge["source"], edge["target"])
        if graph.number_of_nodes():
            pos = nx.spring_layout(graph, seed=42)
            ex, ey = [], []
            for x, y in graph.edges():
                ex += [pos[x][0], pos[y][0], None]
                ey += [pos[x][1], pos[y][1], None]
            fig = go.Figure()
            fig.add_trace(go.Scatter(x=ex, y=ey, mode="lines",
                line=dict(width=1.4, color="#31556b"), hoverinfo="none"))
            fig.add_trace(go.Scatter(
                x=[pos[n][0] for n in graph.nodes], y=[pos[n][1] for n in graph.nodes],
                mode="markers+text", text=[graph.nodes[n].get("name", str(n)) for n in graph.nodes],
                textposition="top center",
                marker=dict(size=19, color=["#f0a85a" if graph.nodes[n].get("risk") == "High" else "#42d9bc" for n in graph.nodes],
                            line=dict(width=1, color="#d5fff5")),
                hovertext=[f'{graph.nodes[n].get("name","")} | {graph.nodes[n].get("category","")} | {graph.nodes[n].get("risk","")}' for n in graph.nodes],
                hoverinfo="text"
            ))
            fig.update_layout(template="plotly_dark", height=430, paper_bgcolor="#0b1421",
                plot_bgcolor="#0b1421", showlegend=False, margin=dict(l=5,r=5,t=10,b=5),
                xaxis_visible=False, yaxis_visible=False)
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No graph data available.")
    with right:
        st.markdown("### Entity composition")
        df = pd.DataFrame(entities)
        if not df.empty and "category" in df:
            fig = px.pie(df, names="category", hole=.62, template="plotly_dark")
            fig.update_layout(height=300, paper_bgcolor="#0b1421", margin=dict(t=10,b=10))
            st.plotly_chart(fig, use_container_width=True)
        st.metric("Network density", dashboard.get("network", {}).get("density", 0))
        st.metric("Connected components", dashboard.get("network", {}).get("components", 0))
        st.markdown("### Tool status")
        for label, tool in [("Nmap", "nmap"), ("TShark", "tshark"), ("Wireshark", "wireshark"), ("Zenmap", "zenmap")]:
            st.write(("🟢 " if command_exists(tool) else "⚪ ") + label)
    section("RECENT ACTIVITY")
    if events:
        st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)
    else:
        st.info("No events recorded yet.")
    section("QUICK ACCESS")
    q1,q2,q3 = st.columns(3)
    with q1:
        if st.button("⌁  Analyze traffic", use_container_width=True):
            st.session_state.shadow_page = "Traffic Analyzer"; st.rerun()
    with q2:
        if st.button("⌖  Open Nmap workstation", use_container_width=True):
            st.session_state.shadow_page = "Nmap Workstation"; st.rerun()
    with q3:
        if st.button("◉  Open Wireshark workstation", use_container_width=True):
            st.session_state.shadow_page = "Wireshark Workstation"; st.rerun()


# --------------------------- NETWORK EXPLORER ---------------------------

elif page == "Network Explorer":
    page_header("Network Explorer", "Interactive graph exploration of recorded entity relationships")
    nodes = network.get("nodes", [])
    if not nodes:
        st.info("No network entities are available.")
    else:
        categories = sorted({n.get("category", "Unknown") for n in nodes})
        selected_categories = st.multiselect("Filter categories", categories, default=categories)
        visible = [n for n in nodes if n.get("category", "Unknown") in selected_categories]
        visible_ids = {n["id"] for n in visible}
        graph = nx.Graph()
        for n in visible:
            graph.add_node(n["id"], **n)
        for edge in network.get("edges", []):
            if edge["source"] in visible_ids and edge["target"] in visible_ids:
                graph.add_edge(edge["source"], edge["target"], **edge)
        if graph.number_of_nodes():
            pos = nx.spring_layout(graph, seed=42)
            ex, ey = [], []
            for x, y in graph.edges():
                ex += [pos[x][0], pos[y][0], None]
                ey += [pos[x][1], pos[y][1], None]
            fig = go.Figure()
            fig.add_trace(go.Scatter(x=ex,y=ey,mode="lines",line=dict(color="#3d627a",width=2),hoverinfo="none"))
            fig.add_trace(go.Scatter(
                x=[pos[n][0] for n in graph.nodes], y=[pos[n][1] for n in graph.nodes],
                mode="markers+text", text=[graph.nodes[n].get("name","") for n in graph.nodes],
                textposition="top center",
                marker=dict(size=25, color=["#f0a85a" if graph.nodes[n].get("risk") == "High" else "#40d8bb" for n in graph.nodes],
                            line=dict(width=1,color="#e4fff8")),
                hovertext=[f'{graph.nodes[n].get("name","")} | {graph.nodes[n].get("category","")} | label: {graph.nodes[n].get("risk","")}' for n in graph.nodes],
                hoverinfo="text"
            ))
            fig.update_layout(template="plotly_dark",height=570,paper_bgcolor="#070b13",
                plot_bgcolor="#0d1827",showlegend=False,xaxis_visible=False,yaxis_visible=False)
            st.plotly_chart(fig,use_container_width=True)
            names = {n["name"]: n for n in visible}
            selected = st.selectbox("Inspect entity", list(names))
            st.json(names[selected])
        else:
            st.info("No entities match the selected categories.")
    if connections:
        with st.expander("View relationship table"):
            st.dataframe(pd.DataFrame(connections), use_container_width=True, hide_index=True)


# --------------------------- ENTITY INTELLIGENCE ---------------------------

elif page == "Entity Intelligence":
    page_header("Entity Intelligence", "Search, inspect, add and remove entities in the investigation dataset")
    df = pd.DataFrame(entities)
    query = st.text_input("⌕ Search entities by name or category")
    if not df.empty:
        if query:
            mask = df.astype(str).apply(lambda col: col.str.contains(query, case=False, na=False)).any(axis=1)
            df = df[mask]
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No entities stored.")
    with st.expander("＋ Register new entity"):
        with st.form("final_entity_form"):
            name = st.text_input("Entity name")
            category = st.selectbox("Category", ["Person", "Organization", "Location", "Device", "Domain", "Other"])
            risk = st.selectbox("Dataset label", ["Low", "Medium", "High"])
            description = st.text_area("Description")
            submitted = st.form_submit_button("CREATE ENTITY")
            if submitted:
                if not name.strip():
                    st.warning("Enter an entity name.")
                elif api_post("/api/entities", {"name":name.strip(),"category":category,"risk":risk,"description":description}):
                    st.success("Entity created.")
                    st.rerun()
    if entities:
        with st.expander("Delete an entity"):
            labels = {f'{e.get("id")} — {e.get("name")}': e.get("id") for e in entities}
            chosen = st.selectbox("Select entity", list(labels))
            if st.button("DELETE SELECTED ENTITY"):
                result = api_delete(f"/api/entities/{labels[chosen]}")
                if result:
                    st.success("Entity deleted.")
                    st.rerun()


# --------------------------- COMMUNITY DETECTION ---------------------------

elif page == "Community Detection":
    page_header("Community Detection", "Graph-based grouping of connected entities")
    st.metric("Detected communities", len(communities))
    if communities:
        for group in communities:
            with st.expander(f'COMMUNITY {group.get("community")}  /  {group.get("size")} MEMBERS'):
                st.write(" • ".join(group.get("members", [])))
    else:
        st.info("No community groups available.")
    st.info("Communities describe graph connectivity; they do not establish shared intent or wrongdoing.")


# --------------------------- ANOMALY DETECTION ---------------------------

elif page == "Anomaly Detection":
    page_header("Anomaly Detection", "Explainable connectivity indicators for analyst review")
    st.metric("Connectivity indicators", len(anomalies))
    if anomalies:
        st.dataframe(pd.DataFrame(anomalies), use_container_width=True, hide_index=True)
    else:
        st.success("No connectivity indicators were triggered.")
    st.warning("Current backend logic flags nodes with degree ≥ 3. This is a basic heuristic, not AI or proof of malicious activity.")


# --------------------------- TIMELINE ---------------------------

elif page == "Timeline Analysis":
    page_header("Timeline Analysis", "Chronological view of recorded dataset events")
    df = pd.DataFrame(events)
    if not df.empty:
        df["event_date"] = pd.to_datetime(df["event_date"], errors="coerce")
        fig = px.scatter(df, x="event_date", y="event_type", text="title",
                         color="event_type", hover_data=["description"], template="plotly_dark")
        fig.update_traces(marker=dict(size=14))
        fig.update_layout(height=450,paper_bgcolor="#070b13",plot_bgcolor="#0d1827")
        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No timeline events available.")


# --------------------------- INVESTIGATION BOARD ---------------------------

elif page == "Investigation Board":
    page_header("Investigation Board", "Create, review and track investigation cases")
    st.metric("Total cases", len(cases))
    if cases:
        st.dataframe(pd.DataFrame(cases), use_container_width=True, hide_index=True)
    else:
        st.info("No investigation cases found.")
    with st.expander("＋ Create investigation case"):
        with st.form("final_case_form"):
            title = st.text_input("Case title")
            priority = st.selectbox("Priority", ["Low", "Medium", "High", "Critical"])
            notes = st.text_area("Investigation notes")
            submitted = st.form_submit_button("CREATE CASE")
            if submitted:
                if not title.strip():
                    st.warning("Enter a case title.")
                elif api_post("/api/cases", {"title":title.strip(),"priority":priority,"notes":notes,"status":"Open"}):
                    st.success("Case created.")
                    st.rerun()


# --------------------------- REPORTS ---------------------------

elif page == "Reports":
    page_header("Reports & Exports", "Generate PDF, JSON and CSV reports from the existing SHADOW database")
    report = api_get("/api/reports")
    if report:
        st.json(report.get("dashboard", {}))
        st.download_button("⬇ DOWNLOAD COMPLETE JSON", json.dumps(report, indent=2),
                           file_name="SHADOW_Investigation_Report.json", mime="application/json",
                           use_container_width=True)
        for key, filename in [("entities","SHADOW_Entities.csv"),("connections","SHADOW_Connections.csv"),
                              ("events","SHADOW_Events.csv"),("cases","SHADOW_Cases.csv")]:
            st.download_button(f"⬇ DOWNLOAD {key.upper()} CSV",
                pd.DataFrame(report.get(key, [])).to_csv(index=False),
                file_name=filename, mime="text/csv", use_container_width=True)
        if st.button("GENERATE PDF INTELLIGENCE REPORT", use_container_width=True):
            try:
                pdf_bytes = make_pdf(report)
                st.download_button("⬇ DOWNLOAD PDF REPORT", pdf_bytes,
                    file_name="SHADOW_Intelligence_Report.pdf", mime="application/pdf",
                    use_container_width=True)
            except Exception as exc:
                st.error(f"PDF generation failed: {exc}")
    else:
        st.error("Could not retrieve report data from the backend.")


# --------------------------- DATA MANAGEMENT ---------------------------

elif page == "Data Management":
    page_header("Data Management", "Inspect the underlying entities, connections and event records")
    tab1, tab2, tab3, tab4 = st.tabs(["ENTITIES", "CONNECTIONS", "EVENTS", "CASES"])
    with tab1:
        st.dataframe(pd.DataFrame(entities), use_container_width=True, hide_index=True)
    with tab2:
        st.dataframe(pd.DataFrame(connections), use_container_width=True, hide_index=True)
    with tab3:
        st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)
    with tab4:
        st.dataframe(pd.DataFrame(cases), use_container_width=True, hide_index=True)


# --------------------------- TRAFFIC ANALYZER ---------------------------

elif page == "Traffic Analyzer":
    page_header(
        "Traffic Analyzer",
        "PCAP evidence ingestion • Packet intelligence • Network traffic analysis"
    )

    capture_dir = Path(__file__).resolve().parent / "data" / "captures"
    capture_dir.mkdir(parents=True, exist_ok=True)

    st.markdown("### EVIDENCE INGESTION")
    upload = st.file_uploader(
        "UPLOAD PCAP / PCAPNG",
        type=["pcap", "pcapng"],
        key="evidence_upload"
    )

    if upload:
        st.caption(f"Selected: {upload.name} • {upload.size:,} bytes")

        if upload.size > PCAP_MAX_BYTES:
            st.error("File exceeds the 100 MB upload limit.")
        elif st.button("IMPORT INTO EVIDENCE LIBRARY", type="primary",
                       use_container_width=True):
            try:
                safe_name = "".join(
                    c if c.isalnum() or c in "._-" else "_"
                    for c in Path(upload.name).name
                )
                if not safe_name.lower().endswith((".pcap", ".pcapng")):
                    raise ValueError("Unsupported capture file.")

                destination = capture_dir / safe_name

                if destination.exists():
                    destination = capture_dir / (
                        f"{destination.stem}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
                        f"{destination.suffix}"
                    )

                destination.write_bytes(upload.getvalue())

                response = requests.post(
                    f"{API}/api/pcap/import/{destination.name}",
                    timeout=120
                )
                response.raise_for_status()
                result = response.json()

                if result.get("duplicate"):
                    st.info("This capture already exists in the Evidence Library.")
                else:
                    st.success("Capture imported successfully.")

                st.session_state["selected_evidence_id"] = (
                    result.get("evidence", {}).get("id")
                )
                st.rerun()

            except Exception as exc:
                st.error(f"Import failed: {exc}")

    st.divider()

    # Evidence Library
    st.markdown("### EVIDENCE LIBRARY")

    if st.button("↻ REFRESH EVIDENCE", use_container_width=True):
        st.rerun()

    evidence_items = api_get("/api/pcap/evidence", [])

    if not isinstance(evidence_items, list):
        evidence_items = []

    if not evidence_items:
        st.info("No imported evidence found. Upload a PCAP/PCAPNG file above.")
    else:
        evidence_options = {
            f'#{item["id"]} • {item["filename"]} • {item["packet_count"]:,} packets':
                item["id"]
            for item in evidence_items
        }

        saved_id = st.session_state.get("selected_evidence_id")
        option_labels = list(evidence_options.keys())
        default_index = 0

        if saved_id is not None:
            for index, label in enumerate(option_labels):
                if evidence_options[label] == saved_id:
                    default_index = index
                    break

        selected_label = st.selectbox(
            "SELECT EVIDENCE",
            option_labels,
            index=default_index
        )
        evidence_id = evidence_options[selected_label]
        st.session_state["selected_evidence_id"] = evidence_id

        summary = api_get(
            f"/api/pcap/evidence/{evidence_id}/summary",
            {}
        ) or {}

        evidence = summary.get("evidence", {})

        if evidence:
            st.caption(
                f'File: {evidence.get("filename", "Unknown")}  |  '
                f'SHA-256: {evidence.get("sha256", "Unavailable")}'
            )

            total_packets = int(evidence.get("packet_count", 0))
            total_bytes = int(evidence.get("total_bytes", 0))
            file_size = int(evidence.get("file_size", 0))

            a, b, c, d = st.columns(4)
            a.metric("PACKETS", f"{total_packets:,}")
            b.metric("CAPTURE TRAFFIC", f"{total_bytes / 1024:.2f} KB")
            c.metric("FILE SIZE", f"{file_size / 1024:.2f} KB")
            d.metric("EVIDENCE ID", str(evidence_id))

            st.markdown("### PROTOCOL DISTRIBUTION")
            protocols = summary.get("protocols", [])
            protocol_df = pd.DataFrame(protocols)

            if not protocol_df.empty:
                st.dataframe(
                    protocol_df,
                    use_container_width=True,
                    hide_index=True
                )

                if "protocol" in protocol_df.columns and "packets" in protocol_df.columns:
                    chart_df = protocol_df.copy()
                    chart_df["protocol"] = chart_df["protocol"].astype(str).str.split(":").str[-1]
                    fig = px.pie(
                        chart_df,
                        names="protocol",
                        values="packets",
                        hole=0.55,
                        template="plotly_dark"
                    )
                    fig.update_layout(paper_bgcolor="#070b13")
                    st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("No protocol summary available.")

            left, right = st.columns(2)

            with left:
                st.markdown("### TOP SOURCE ADDRESSES")
                source_df = pd.DataFrame(summary.get("top_sources", []))
                if not source_df.empty:
                    st.dataframe(source_df, use_container_width=True, hide_index=True)
                else:
                    st.info("No source IP metadata.")

            with right:
                st.markdown("### TOP DESTINATION ADDRESSES")
                destination_df = pd.DataFrame(summary.get("top_destinations", []))
                if not destination_df.empty:
                    st.dataframe(destination_df, use_container_width=True, hide_index=True)
                else:
                    st.info("No destination IP metadata.")

            st.markdown("### DESTINATION PORT DISTRIBUTION")
            ports_df = pd.DataFrame(summary.get("destination_ports", []))
            if not ports_df.empty:
                st.dataframe(ports_df, use_container_width=True, hide_index=True)
            else:
                st.info("No destination port metadata.")

            st.markdown("### TRAFFIC TIMELINE")
            timeline = summary.get("timeline", [])

            if timeline:
                timeline_df = pd.DataFrame(timeline)

                if "timestamp" in timeline_df.columns and "packets" in timeline_df.columns:
                    timeline_df["time"] = pd.to_datetime(
                        timeline_df["timestamp"], unit="s", errors="coerce"
                    )
                    fig = px.bar(
                        timeline_df,
                        x="time",
                        y="packets",
                        template="plotly_dark",
                        labels={"time": "Time", "packets": "Packets"}
                    )
                    fig.update_layout(
                        paper_bgcolor="#070b13",
                        plot_bgcolor="#0d1827"
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.dataframe(timeline_df, use_container_width=True, hide_index=True)
            else:
                st.info("No timeline data available.")

            # Packet explorer
            st.markdown("### PACKET EXPLORER")

            page_size = st.selectbox(
                "PACKETS PER PAGE",
                [10, 25, 50, 100],
                index=1
            )
            total_pages = max(1, (total_packets + page_size - 1) // page_size)
            packet_page = st.number_input(
                "PAGE",
                min_value=1,
                max_value=total_pages,
                value=1,
                step=1
            )

            packets = api_get(
                f"/api/pcap/evidence/{evidence_id}/packets"
                f"?limit={page_size}&offset={(packet_page - 1) * page_size}",
                []
            )

            if packets:
                packet_df = pd.DataFrame(packets)
                st.dataframe(
                    packet_df,
                    use_container_width=True,
                    hide_index=True
                )
                st.caption(
                    f"Showing page {packet_page} of {total_pages} "
                    f"• {total_packets:,} total packets"
                )
            else:
                st.info("No packet records available.")

            st.info(
                "These are packet-level observations, not proof of malicious activity. "
                "IP addresses may represent shared infrastructure or service providers. "
                "Encrypted TLS payloads are not decrypted by this analyzer."
            )



# --------------------------- NMAP WORKSTATION ---------------------------

elif page == "Nmap Workstation":
    page_header("Nmap Workstation", "Zenmap-inspired scan profiles, command preview and readable scan output")
    st.warning("Authorized use only: scan your own lab devices or networks where you have explicit permission.")
    nmap_ok = command_exists("nmap")
    zenmap_ok = command_exists("zenmap")
    if not nmap_ok:
        st.error("Nmap is not installed or not on PATH.")
    else:
        st.success("Nmap detected • " + (subprocess.run(["nmap","--version"],capture_output=True,text=True).stdout.splitlines()[0]
                                         if subprocess.run(["nmap","--version"],capture_output=True,text=True).stdout else "Nmap ready"))
    if zenmap_ok:
        if st.button("OPEN ZENMAP GUI", use_container_width=True):
            try:
                subprocess.Popen(["zenmap"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                st.success("Zenmap launched.")
            except Exception as exc:
                st.error(str(exc))
    else:
        st.info("Zenmap GUI is not installed. This page provides a built-in Zenmap-style Nmap workbench.")
    target_text = st.text_input("TARGET IP / PRIVATE CIDR", placeholder="192.168.1.10 or 192.168.1.0/24")
    profile = st.selectbox("SCAN PROFILE", list(nmap_profiles().keys()))
    custom = st.checkbox("CUSTOM PORT RANGE")
    ports_text = ""
    if custom:
        ports_text = st.text_input("Ports (maximum 1,000)", value="22,80,443")
    service_detail = st.checkbox("Enable light service/version detection", value=False,
                                 help="Adds Nmap service/version probing for the selected authorized target.")
    try:
        net = private_ipv4_target(target_text) if target_text.strip() else None
        if net and net.num_addresses > 256:
            raise ValueError("Limit a discovery range to 256 addresses.")
        if net and profile != "Host discovery (ping scan)" and net.num_addresses > 64:
            raise ValueError("For port-scan profiles, limit the target range to 64 addresses.")
        target_valid = net is not None
    except ValueError as exc:
        target_valid = False
        if target_text.strip():
            st.error(str(exc))
    args = list(nmap_profiles()[profile])
    if profile != "Host discovery (ping scan)" and service_detail and "-sV" not in args:
        args += ["-sV","--version-light"]
    if custom and profile != "Host discovery (ping scan)":
        try:
            safe_ports = parse_ports(ports_text)
            args = ["-sT","-T3","-p",safe_ports,"--max-retries","1"]
            if service_detail:
                args += ["-sV","--version-light"]
        except ValueError as exc:
            st.error(str(exc))
            safe_ports = None
    else:
        safe_ports = True
    if target_valid and (not custom or profile == "Host discovery (ping scan)" or safe_ports):
        command_preview = ["nmap"] + args + [str(net)]
        st.markdown("#### Command preview")
        st.code(" ".join(command_preview), language="bash")
        if st.button("▶ EXECUTE SCAN", type="primary", use_container_width=True, disabled=not nmap_ok):
            try:
                with st.spinner("Nmap is scanning the authorized private target..."):
                    result = subprocess.run(command_preview, capture_output=True, text=True, timeout=150)
                st.session_state.nmap_command = " ".join(command_preview)
                st.session_state.nmap_output = result.stdout or result.stderr or "Nmap returned no text output."
                if result.returncode == 0:
                    st.success("Scan completed.")
                else:
                    st.error("Nmap finished with a non-zero exit code. Review output.")
            except subprocess.TimeoutExpired:
                st.error("Scan timed out after 150 seconds.")
            except Exception as exc:
                st.error(f"Could not execute Nmap: {exc}")
    if st.session_state.nmap_output:
        section("SCAN RESULTS")
        st.caption(st.session_state.nmap_command)
        st.code(st.session_state.nmap_output, language="text")
        st.download_button("⬇ SAVE SCAN OUTPUT", st.session_state.nmap_output,
                           file_name="SHADOW_Nmap_Scan.txt", mime="text/plain",
                           use_container_width=True)
    st.caption("SHADOW exposes selected safe scan profiles and a constrained custom port list; it does not pass arbitrary shell commands or evasion/exploit options.")


# --------------------------- WIRESHARK WORKSTATION ---------------------------

elif page == "Wireshark Workstation":
    page_header("Wireshark Workstation", "Launch Wireshark, open capture files and inspect local interfaces")
    wireshark_ok, tshark_ok = command_exists("wireshark"), command_exists("tshark")
    a,b,c = st.columns(3)
    a.metric("Wireshark GUI", "READY" if wireshark_ok else "NOT FOUND")
    b.metric("TShark engine", "READY" if tshark_ok else "NOT FOUND")
    c.metric("Scapy parser", "READY")
    if not wireshark_ok:
        st.warning("Wireshark GUI was not found on PATH.")
    else:
        if st.button("◉ LAUNCH WIRESHARK", use_container_width=True):
            try:
                subprocess.Popen(["wireshark"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                st.success("Wireshark launched on this Ubuntu desktop.")
            except Exception as exc:
                st.error(f"Could not launch Wireshark: {exc}")
    section("OPEN A CAPTURE IN WIRESHARK")
    capture_upload = st.file_uploader("SELECT PCAP / PCAPNG FILE", type=["pcap","pcapng"], key="wireshark_upload")
    if capture_upload and st.button("OPEN SELECTED FILE IN WIRESHARK", use_container_width=True):
        if not wireshark_ok:
            st.error("Wireshark GUI is unavailable.")
        elif capture_upload.size > PCAP_MAX_BYTES:
            st.error("Capture exceeds the 100 MB upload limit.")
        else:
            safe_name = Path(capture_upload.name).name
            target_path = Path(tempfile.gettempdir()) / f"shadow_{safe_name}"
            target_path.write_bytes(capture_upload.getvalue())
            try:
                subprocess.Popen(["wireshark", str(target_path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                st.success(f"Opened {safe_name} in Wireshark.")
            except Exception as exc:
                st.error(str(exc))
    section("LOCAL CAPTURE INTERFACES")
    if tshark_ok:
        try:
            interfaces_result = subprocess.run(["tshark","-D"],capture_output=True,text=True,timeout=10)
            interface_lines = [line.strip() for line in interfaces_result.stdout.splitlines() if line.strip()]
            if interface_lines:
                selected_line = st.selectbox("Available interfaces", interface_lines)
                interface_id = selected_line.split(".",1)[0].strip()
                st.caption("Choose an interface and start a live capture in the Wireshark GUI.")
                if wireshark_ok and st.button("START LIVE CAPTURE IN WIRESHARK", use_container_width=True):
                    subprocess.Popen(["wireshark","-k","-i",interface_id],
                                     stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    st.success("Wireshark live capture requested. Capture only networks/devices you are authorized to monitor.")
            else:
                st.info("TShark did not report any capture interfaces.")
        except Exception as exc:
            st.warning(f"Could not list interfaces: {exc}")
    else:
        st.info("Install TShark to list local capture interfaces.")
    st.caption("Live capture availability depends on Linux capture permissions and the desktop session. You can still open existing capture files.")


# --------------------------- ALERTS CENTRE ---------------------------

elif page == "Alerts Centre":
    page_header("Alerts Centre", "Central review of capture indicators and graph connectivity observations")
    capture = st.session_state.capture_data
    capture_alerts = capture.get("indicators", []) if capture else []
    graph_alerts = anomalies or []
    a,b = st.columns(2)
    a.metric("Traffic indicators", len(capture_alerts))
    b.metric("Graph indicators", len(graph_alerts))
    if not capture and not graph_alerts:
        st.info("No capture loaded and no graph connectivity indicators were returned.")
    if capture_alerts:
        section("TRAFFIC ANALYZER INDICATORS")
        for idx, alert in enumerate(capture_alerts,1):
            if alert["severity"] == "REVIEW":
                st.warning(f'{idx:02d}  •  {alert["type"]}  •  {alert["detail"]}')
            else:
                st.info(f'{idx:02d}  •  {alert["type"]}  •  {alert["detail"]}')
    if graph_alerts:
        section("ENTITY CONNECTIVITY INDICATORS")
        st.dataframe(pd.DataFrame(graph_alerts),use_container_width=True,hide_index=True)
    st.caption("All alerts are explainable heuristics requiring analyst validation. They are not confirmed threat detections.")


# --------------------------- FOOTER ---------------------------

st.divider()
st.caption("SHADOW • Local cyber-intelligence workstation • Existing investigation data is stored in the local SQLite database.")
