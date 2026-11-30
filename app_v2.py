import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import networkx as nx
import requests
import json
import io
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet

API = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="SHADOW 2.0",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

html, body, [class*="css"] {
    font-family: Inter, sans-serif;
}
.stApp {
    background: #080d18;
    color: #e7edf7;
}
section[data-testid="stSidebar"] {
    background: #0c1423;
    border-right: 1px solid #263650;
}
div[data-testid="stMetric"] {
    background: linear-gradient(140deg,#14243a,#101827);
    border: 1px solid #263650;
    padding: 20px;
    border-radius: 13px;
}
div[data-testid="stMetricValue"] {
    color: #55d6be;
}
h1,h2,h3 {
    color: #f0f5ff;
}
.stButton>button {
    background: #167c79;
    color: white;
    border: 0;
    border-radius: 8px;
    font-weight: 600;
}
.stButton>button:hover {
    background: #20a69b;
    color: white;
}
.shadow-card {
    background: #101b2d;
    border: 1px solid #263650;
    padding: 18px;
    border-radius: 12px;
}
.shadow-tag {
    color: #55d6be;
    letter-spacing: 3px;
    font-size: 11px;
    font-weight: 800;
}
</style>
""", unsafe_allow_html=True)


# ---------------- API ----------------

def api(path):
    try:
        r = requests.get(API + path, timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None


def post(path, payload):
    try:
        r = requests.post(API + path, json=payload, timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"Backend error: {e}")
        return None


def page_header(title, subtitle):
    st.markdown(
        '<div class="shadow-tag">SHADOW / INTELLIGENCE SYSTEM 2.0</div>',
        unsafe_allow_html=True
    )
    st.title(title)
    st.caption(subtitle)
    st.divider()


def make_pdf(report):
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("SHADOW 2.0", styles["Title"]))
    story.append(Paragraph("Intelligence Analysis Report", styles["Heading2"]))
    story.append(Paragraph(
        "Generated: " + datetime.now().strftime("%d %B %Y, %H:%M"),
        styles["Normal"]
    ))
    story.append(Spacer(1, 18))

    dash = report.get("dashboard", {})
    story.append(Paragraph("Executive Summary", styles["Heading2"]))

    summary = [
        ["Metric", "Value"],
        ["Entities", str(dash.get("entities", 0))],
        ["Connections", str(dash.get("connections", 0))],
        ["Communities", str(dash.get("communities", 0))],
        ["Cases", str(dash.get("cases", 0))],
        ["Open cases", str(dash.get("open_cases", 0))],
        ["Events", str(dash.get("events", 0))]
    ]

    table = Table(summary, colWidths=[220, 150])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#16334a")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 0.5, colors.grey),
        ("PADDING", (0,0), (-1,-1), 8)
    ]))
    story.append(table)
    story.append(Spacer(1, 18))

    story.append(Paragraph("Entities", styles["Heading2"]))
    entity_data = [["ID", "Name", "Category", "Dataset label"]]
    for e in report.get("entities", []):
        entity_data.append([
            str(e.get("id", "")),
            str(e.get("name", "")),
            str(e.get("category", "")),
            str(e.get("risk", ""))
        ])

    if len(entity_data) > 1:
        t = Table(entity_data, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#16334a")),
            ("TEXTCOLOR", (0,0), (-1,0), colors.white),
            ("GRID", (0,0), (-1,-1), 0.4, colors.grey),
            ("FONTSIZE", (0,0), (-1,-1), 8),
            ("PADDING", (0,0), (-1,-1), 5)
        ]))
        story.append(t)

    story.append(Spacer(1, 18))
    story.append(Paragraph("Analytical Limitations", styles["Heading2"]))
    story.append(Paragraph(
        "This report contains synthetic demonstration data and "
        "algorithmic observations. Dataset labels and network patterns "
        "are not proof of wrongdoing. Findings require independent "
        "human verification.",
        styles["Normal"]
    ))

    doc.build(story)
    buffer.seek(0)
    return buffer.getvalue()


# ---------------- DATA ----------------

health = api("/health")

with st.sidebar:
    st.markdown("# ◈ SHADOW")
    st.caption("INTELLIGENCE ANALYSIS PLATFORM")
    st.markdown("### SYSTEM 2.0")
    st.divider()

    page = st.radio("NAVIGATION", [
        "Overview",
        "Network Explorer",
        "Entity Intelligence",
        "Community Analysis",
        "Anomaly Analysis",
        "Timeline",
        "Investigation Cases",
        "Reports",
        "Data Management"
    ])

    st.divider()

    if health:
        st.success("● BACKEND ONLINE")
    else:
        st.error("● BACKEND OFFLINE")

    st.caption("Version 2.0 | Local instance")
    st.caption("Synthetic demonstration dataset")

if not health:
    st.error("Backend is offline. Start the backend first.")
    st.code("uvicorn backend.main:app --host 127.0.0.1 --port 8000")
    st.stop()

dashboard = api("/api/dashboard")
entities = api("/api/entities") or []
network = api("/api/network") or {"nodes": [], "edges": []}
events = api("/api/events") or []
cases = api("/api/cases") or []
communities = api("/api/communities") or []
anomalies = api("/api/anomalies") or []
connections = api("/api/connections") or []


# ---------------- OVERVIEW ----------------

if page == "Overview":
    page_header(
        "Intelligence Overview",
        "System-wide metrics and investigation activity"
    )

    a,b,c,d,e = st.columns(5)
    a.metric("Entities", dashboard["entities"])
    b.metric("Connections", dashboard["connections"])
    c.metric("Communities", dashboard["communities"])
    d.metric("Open Cases", dashboard["open_cases"])
    e.metric("Events", dashboard["events"])

    st.subheader("Network Intelligence")

    left, right = st.columns([1.7, 1])

    with left:
        G = nx.Graph()

        for n in network["nodes"]:
            G.add_node(n["id"], **n)

        for edge in network["edges"]:
            G.add_edge(edge["source"], edge["target"])

        if G.number_of_nodes():
            pos = nx.spring_layout(G, seed=42)

            edge_x, edge_y = [], []
            for x, y in G.edges():
                edge_x += [pos[x][0], pos[y][0], None]
                edge_y += [pos[x][1], pos[y][1], None]

            fig = go.Figure()
            fig.add_trace(go.Scatter(
                x=edge_x, y=edge_y,
                mode="lines",
                line=dict(width=1.5, color="#42617e"),
                hoverinfo="none"
            ))

            fig.add_trace(go.Scatter(
                x=[pos[n][0] for n in G.nodes],
                y=[pos[n][1] for n in G.nodes],
                mode="markers+text",
                text=[G.nodes[n]["name"] for n in G.nodes],
                textposition="top center",
                marker=dict(
                    size=19,
                    color=[
                        "#e3a65b" if G.nodes[n].get("risk") == "High"
                        else "#39c9b2"
                        for n in G.nodes
                    ]
                ),
                hovertext=[
                    f"{G.nodes[n]['name']} | {G.nodes[n].get('category','')}"
                    for n in G.nodes
                ],
                hoverinfo="text"
            ))

            fig.update_layout(
                height=440,
                template="plotly_dark",
                paper_bgcolor="#101b2d",
                plot_bgcolor="#101b2d",
                showlegend=False,
                xaxis_visible=False,
                yaxis_visible=False
            )
            st.plotly_chart(fig, use_container_width=True)

    with right:
        st.subheader("Entity Composition")
        df = pd.DataFrame(entities)

        if not df.empty:
            fig = px.pie(
                df,
                names="category",
                hole=0.62,
                color_discrete_sequence=["#39c9b2", "#6688d7", "#e3a65b"]
            )
            fig.update_layout(
                template="plotly_dark",
                paper_bgcolor="#101b2d",
                height=300
            )
            st.plotly_chart(fig, use_container_width=True)

        st.metric("Network Density", dashboard["network"]["density"])
        st.metric("Connected Components", dashboard["network"]["components"])

    st.subheader("Recent Events")
    st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)


# ---------------- NETWORK ----------------

elif page == "Network Explorer":
    page_header(
        "Network Explorer",
        "Interactive exploration of entity relationships"
    )

    if not network["nodes"]:
        st.info("No network data available.")
    else:
        G = nx.Graph()

        for n in network["nodes"]:
            G.add_node(n["id"], **n)

        for edge in network["edges"]:
            G.add_edge(
                edge["source"],
                edge["target"],
                relationship=edge.get("relationship", "Association")
            )

        selected_category = st.multiselect(
            "Filter by category",
            sorted(set(n["category"] for n in network["nodes"])),
            default=sorted(set(n["category"] for n in network["nodes"]))
        )

        visible = [
            n for n in network["nodes"]
            if n["category"] in selected_category
        ]
        visible_ids = {n["id"] for n in visible}
        H = G.subgraph(visible_ids)

        pos = nx.spring_layout(H, seed=42)

        edge_x, edge_y = [], []
        for x, y in H.edges():
            edge_x += [pos[x][0], pos[y][0], None]
            edge_y += [pos[x][1], pos[y][1], None]

        fig = go.Figure()

        fig.add_trace(go.Scatter(
            x=edge_x, y=edge_y,
            mode="lines",
            line=dict(width=2, color="#49617d"),
            hoverinfo="none"
        ))

        fig.add_trace(go.Scatter(
            x=[pos[n][0] for n in H.nodes],
            y=[pos[n][1] for n in H.nodes],
            mode="markers+text",
            text=[H.nodes[n]["name"] for n in H.nodes],
            textposition="top center",
            marker=dict(
                size=25,
                color=[
                    "#e3a65b" if H.nodes[n].get("risk") == "High"
                    else "#39c9b2"
                    for n in H.nodes
                ],
                line=dict(width=1, color="white")
            ),
            hovertext=[
                f"{H.nodes[n]['name']} | {H.nodes[n].get('risk','')}"
                for n in H.nodes
            ],
            hoverinfo="text"
        ))

        fig.update_layout(
            template="plotly_dark",
            height=620,
            paper_bgcolor="#080d18",
            plot_bgcolor="#101b2d",
            showlegend=False,
            xaxis_visible=False,
            yaxis_visible=False
        )

        st.plotly_chart(fig, use_container_width=True)
        st.caption("Colours show synthetic dataset labels, not verified risk.")

        selected = st.selectbox(
            "Inspect an entity",
            [n["name"] for n in visible]
        )

        match = next((n for n in visible if n["name"] == selected), None)
        if match:
            st.json(match)


# ---------------- ENTITIES ----------------

elif page == "Entity Intelligence":
    page_header(
        "Entity Intelligence",
        "Search, inspect and register entities"
    )

    df = pd.DataFrame(entities)
    query = st.text_input("Search by entity name")

    if not df.empty:
        if query:
            df = df[df["name"].str.contains(query, case=False, na=False)]

        st.dataframe(df, use_container_width=True, hide_index=True)

    with st.expander("＋ Register New Entity"):
        with st.form("entity_form_v2"):
            name = st.text_input("Entity name")
            category = st.selectbox(
                "Category",
                ["Person", "Organization", "Location", "Other"]
            )
            risk = st.selectbox(
                "Dataset label",
                ["Low", "Medium", "High"]
            )
            description = st.text_area("Description")

            if st.form_submit_button("Create Entity"):
                if not name.strip():
                    st.warning("Enter an entity name.")
                elif post("/api/entities", {
                    "name": name,
                    "category": category,
                    "risk": risk,
                    "description": description
                }):
                    st.success("Entity created.")
                    st.rerun()


# ---------------- COMMUNITIES ----------------

elif page == "Community Analysis":
    page_header(
        "Community Analysis",
        "Graph-based grouping of connected entities"
    )

    st.metric("Detected Communities", len(communities))

    for group in communities:
        with st.expander(
            f"Community {group['community']} — {group['size']} members"
        ):
            for member in group["members"]:
                st.write("•", member)

    st.info(
        "Graph communities describe connectivity. "
        "They do not establish shared intent or wrongdoing."
    )


# ---------------- ANOMALIES ----------------

elif page == "Anomaly Analysis":
    page_header(
        "Anomaly Analysis",
        "Explainable connectivity indicators for analyst review"
    )

    st.metric("Connectivity Indicators", len(anomalies))

    if anomalies:
        st.dataframe(
            pd.DataFrame(anomalies),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.success("No connectivity indicators found.")

    st.warning(
        "These are basic graph connectivity indicators, not AI predictions "
        "or evidence of criminal activity."
    )


# ---------------- TIMELINE ----------------

elif page == "Timeline":
    page_header(
        "Evidence Timeline",
        "Chronological view of recorded dataset events"
    )

    df = pd.DataFrame(events)

    if not df.empty:
        df["event_date"] = pd.to_datetime(
            df["event_date"], errors="coerce"
        )

        fig = px.scatter(
            df,
            x="event_date",
            y="event_type",
            text="title",
            color="event_type",
            hover_data=["description"],
            template="plotly_dark"
        )

        fig.update_layout(
            height=450,
            paper_bgcolor="#080d18",
            plot_bgcolor="#101b2d"
        )

        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No events recorded.")


# ---------------- CASES ----------------

elif page == "Investigation Cases":
    page_header(
        "Investigation Management",
        "Create and review investigation cases"
    )

    st.metric("Total Cases", len(cases))

    if cases:
        st.dataframe(
            pd.DataFrame(cases),
            use_container_width=True,
            hide_index=True
        )

    with st.expander("＋ Create Investigation"):
        with st.form("case_form_v2"):
            title = st.text_input("Case title")
            priority = st.selectbox(
                "Priority", ["Low", "Medium", "High"]
            )
            notes = st.text_area("Analyst notes")

            if st.form_submit_button("Create Case"):
                if not title.strip():
                    st.warning("Enter a case title.")
                elif post("/api/cases", {
                    "title": title,
                    "priority": priority,
                    "notes": notes
                }):
                    st.success("Case created.")
                    st.rerun()


# ---------------- REPORTS ----------------

elif page == "Reports":
    page_header(
        "Intelligence Reports",
        "Generate and export investigation summaries"
    )

    report = api("/api/reports")

    if report:
        st.json(report["dashboard"])

        st.download_button(
            "Download Complete JSON Report",
            json.dumps(report, indent=2),
            file_name="SHADOW_2_Report.json",
            mime="application/json"
        )

        st.download_button(
            "Download Entities CSV",
            pd.DataFrame(report["entities"]).to_csv(index=False),
            file_name="SHADOW_Entities.csv",
            mime="text/csv"
        )

        st.download_button(
            "Download Cases CSV",
            pd.DataFrame(report["cases"]).to_csv(index=False),
            file_name="SHADOW_Cases.csv",
            mime="text/csv"
        )

        if st.button("Generate PDF Intelligence Report"):
            try:
                pdf = make_pdf(report)
                st.download_button(
                    "Download PDF Report",
                    pdf,
                    file_name="SHADOW_Intelligence_Report.pdf",
                    mime="application/pdf"
                )
            except Exception as e:
                st.error(f"PDF generation failed: {e}")


# ---------------- DATA MANAGEMENT ----------------

elif page == "Data Management":
    page_header(
        "Data Management",
        "Review the underlying demonstration dataset"
    )

    tab1, tab2, tab3 = st.tabs([
        "Entities", "Connections", "Events"
    ])

    with tab1:
        st.dataframe(
            pd.DataFrame(entities),
            use_container_width=True,
            hide_index=True
        )

    with tab2:
        st.dataframe(
            pd.DataFrame(connections),
            use_container_width=True,
            hide_index=True
        )

    with tab3:
        st.dataframe(
            pd.DataFrame(events),
            use_container_width=True,
            hide_index=True
        )


st.divider()
st.caption(
    "SHADOW 2.0 | Local Intelligence Analysis Platform | "
    "Synthetic demonstration data"
)
