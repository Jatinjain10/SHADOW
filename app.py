import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import networkx as nx
import requests
import json
from datetime import datetime

API = "http://127.0.0.1:8000"

st.set_page_config(
    page_title="SHADOW Intelligence",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html,body,[class*="css"] {font-family:Inter,sans-serif;}
.stApp {background:#080d18;color:#e7edf7;}
section[data-testid="stSidebar"] {background:#0c1423;border-right:1px solid #202b40;}
section[data-testid="stSidebar"] * {color:#dce6f5;}
div[data-testid="stMetric"] {
 background:linear-gradient(140deg,#111e32,#101827);
 border:1px solid #263650;padding:19px;border-radius:12px;
}
div[data-testid="stMetricValue"] {color:#55d6be;}
h1,h2,h3 {color:#f0f5ff;}
p {color:#aab8cc;}
.stButton>button {
 background:#167c79;color:white;border:0;border-radius:8px;
 padding:9px 18px;font-weight:600;
}
.stButton>button:hover {background:#20a69b;color:white;}
div[data-testid="stDataFrame"] {border:1px solid #263650;border-radius:10px;}
header[data-testid="stHeader"] {background:#080d18;}
.shadow-tag {color:#55d6be;letter-spacing:3px;font-size:11px;font-weight:800;}
.shadow-card {background:#101b2d;border:1px solid #263650;padding:18px;border-radius:12px;}
</style>
""",unsafe_allow_html=True)

def api(path):
    try:
        r=requests.get(API+path,timeout=4)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None

def post(path,data):
    try:
        r=requests.post(API+path,json=data,timeout=5)
        r.raise_for_status()
        return r.json()
    except Exception as e:
        st.error(f"Backend error: {e}")
        return None

def header(title,subtitle):
    st.markdown('<div class="shadow-tag">SHADOW / INTELLIGENCE SYSTEM</div>',unsafe_allow_html=True)
    st.title(title)
    st.caption(subtitle)
    st.divider()

with st.sidebar:
    st.markdown("# ◈ SHADOW")
    st.caption("INTELLIGENCE ANALYSIS PLATFORM")
    st.divider()
    page=st.radio("NAVIGATION",[
        "Overview","Network Explorer","Entity Intelligence",
        "Community Detection","Anomaly Detection","Timeline Analysis",
        "Investigation Board","Reports","Data Management"
    ])
    st.divider()
    health=api("/health")
    if health:
        st.success("● BACKEND ONLINE")
    else:
        st.error("● BACKEND OFFLINE")
    st.caption("Version 1.0.0 | Local instance")
    st.caption("Synthetic demonstration dataset")

data=api("/api/dashboard")
if data is None:
    st.error("Backend is not responding. Start FastAPI on port 8000.")
    st.code("uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload")
    st.stop()

if page=="Overview":
    header("Intelligence Overview","System-wide metrics and investigation activity")
    a,b,c,d=st.columns(4)
    a.metric("Entities",data["entities"])
    b.metric("Connections",data["connections"])
    c.metric("Communities",data["communities"])
    d.metric("Open Cases",data["open_cases"])
    st.subheader("Network Analytics")
    left,right=st.columns([1.5,1])
    network=api("/api/network")
    with left:
        G=nx.Graph()
        for n in network["nodes"]: G.add_node(n["id"],name=n["name"])
        for e in network["edges"]: G.add_edge(e["source"],e["target"])
        pos=nx.spring_layout(G,seed=42)
        edge_x=[];edge_y=[]
        for x,y in G.edges():
            edge_x += [pos[x][0],pos[y][0],None]
            edge_y += [pos[x][1],pos[y][1],None]
        node_x=[pos[n][0] for n in G.nodes()]
        node_y=[pos[n][1] for n in G.nodes()]
        labels=[G.nodes[n]["name"] for n in G.nodes()]
        fig=go.Figure()
        fig.add_trace(go.Scatter(x=edge_x,y=edge_y,mode="lines",
            line=dict(width=1,color="#42617e"),hoverinfo="none"))
        fig.add_trace(go.Scatter(x=node_x,y=node_y,mode="markers+text",
            text=labels,textposition="top center",
            marker=dict(size=17,color="#39c9b2",line=dict(width=1,color="#a6fff0")),
            textfont=dict(color="#dce6f5",size=10)))
        fig.update_layout(height=390,template="plotly_dark",
            paper_bgcolor="#101b2d",plot_bgcolor="#101b2d",
            showlegend=False,margin=dict(l=10,r=10,t=20,b=10),
            xaxis=dict(visible=False),yaxis=dict(visible=False))
        st.plotly_chart(fig,use_container_width=True)
    with right:
        st.markdown("#### Network composition")
        ents=api("/api/entities")
        df=pd.DataFrame(ents)
        if not df.empty:
            fig=px.pie(df,names="category",hole=.65,
                       color_discrete_sequence=["#39c9b2","#6688d7","#e3a65b"])
            fig.update_layout(template="plotly_dark",paper_bgcolor="#101b2d",
                              height=300,margin=dict(t=20,b=10))
            st.plotly_chart(fig,use_container_width=True)
        st.markdown(f"**Network density:** {data['network']['density']}")
        st.markdown(f"**Connected components:** {data['network']['components']}")
    st.subheader("Recent Activity")
    events=api("/api/events")
    st.dataframe(pd.DataFrame(events),use_container_width=True,hide_index=True)

elif page=="Network Explorer":
    header("Network Explorer","Explore synthetic entity relationships")
    network=api("/api/network")
    G=nx.Graph()
    for n in network["nodes"]: G.add_node(n["id"],name=n["name"],risk=n["risk"])
    for e in network["edges"]: G.add_edge(e["source"],e["target"],relationship=e["relationship"])
    pos=nx.spring_layout(G,seed=42)
    ex=[];ey=[]
    for x,y in G.edges():
        ex += [pos[x][0],pos[y][0],None]
        ey += [pos[x][1],pos[y][1],None]
    fig=go.Figure()
    fig.add_trace(go.Scatter(x=ex,y=ey,mode="lines",line=dict(color="#49617d",width=2),hoverinfo="none"))
    fig.add_trace(go.Scatter(
        x=[pos[n][0] for n in G.nodes],y=[pos[n][1] for n in G.nodes],
        text=[G.nodes[n]["name"] for n in G.nodes],mode="markers+text",
        textposition="top center",
        marker=dict(size=23,color=["#e2a34b" if G.nodes[n]["risk"]=="High" else "#39c9b2" for n in G.nodes]),
        hovertext=[f"{G.nodes[n]['name']} | {G.nodes[n]['risk']}" for n in G.nodes],
        hoverinfo="text"
    ))
    fig.update_layout(template="plotly_dark",height=570,paper_bgcolor="#080d18",
        plot_bgcolor="#101b2d",showlegend=False,xaxis_visible=False,yaxis_visible=False)
    st.plotly_chart(fig,use_container_width=True)
    st.caption("Node colours indicate synthetic dataset risk labels, not verified real-world risk.")

elif page=="Entity Intelligence":
    header("Entity Intelligence","Browse and register dataset entities")
    ents=api("/api/entities")
    df=pd.DataFrame(ents)
    query=st.text_input("Search entities")
    if not df.empty:
        if query: df=df[df["name"].str.contains(query,case=False,na=False)]
        st.dataframe(df,use_container_width=True,hide_index=True)
    with st.expander("＋ Register new entity"):
        with st.form("entity_form"):
            name=st.text_input("Entity name")
            category=st.selectbox("Category",["Person","Organization","Location","Other"])
            risk=st.selectbox("Dataset label",["Low","Medium","High"])
            desc=st.text_area("Description")
            submitted=st.form_submit_button("Create entity")
            if submitted and name.strip():
                if post("/api/entities",{"name":name,"category":category,"risk":risk,"description":desc}):
                    st.success("Entity created.")
                    st.rerun()

elif page=="Community Detection":
    header("Community Detection","Graph-based grouping of connected entities")
    groups=api("/api/communities")
    st.metric("Detected communities",len(groups))
    for g in groups:
        with st.expander(f"Community {g['community']} — {g['size']} members"):
            for member in g["members"]: st.write("•",member)
    st.info("Communities represent graph connectivity, not evidence of shared intent or wrongdoing.")

elif page=="Anomaly Detection":
    header("Anomaly Detection","Connectivity indicators for analyst review")
    items=api("/api/anomalies")
    st.metric("Connectivity indicators",len(items))
    if items:
        st.dataframe(pd.DataFrame(items),use_container_width=True,hide_index=True)
    else: st.success("No indicators found.")
    st.warning("High connectivity is not proof of suspicious or criminal activity.")

elif page=="Timeline Analysis":
    header("Timeline Analysis","Chronological view of synthetic dataset events")
    events=api("/api/events")
    df=pd.DataFrame(events)
    if not df.empty:
        df["event_date"]=pd.to_datetime(df["event_date"])
        fig=px.scatter(df,x="event_date",y="event_type",text="title",
                       color="event_type",hover_data=["description"],
                       template="plotly_dark")
        fig.update_layout(paper_bgcolor="#080d18",plot_bgcolor="#101b2d",height=420)
        st.plotly_chart(fig,use_container_width=True)
        st.dataframe(df,use_container_width=True,hide_index=True)

elif page=="Investigation Board":
    header("Investigation Board","Track and manage analysis cases")
    cases=api("/api/cases")
    st.dataframe(pd.DataFrame(cases),use_container_width=True,hide_index=True)
    with st.expander("＋ Create investigation"):
        with st.form("case_form"):
            title=st.text_input("Case title")
            priority=st.selectbox("Priority",["Low","Medium","High"])
            notes=st.text_area("Analyst notes")
            if st.form_submit_button("Create case") and title.strip():
                if post("/api/cases",{"title":title,"priority":priority,"notes":notes}):
                    st.success("Case created.")
                    st.rerun()

elif page=="Reports":
    header("Reports & Exports","Export current synthetic analysis data")
    report=api("/api/reports")
    st.json(report["dashboard"])
    st.download_button("Download complete JSON report",
        json.dumps(report,indent=2),file_name="shadow_report.json",
        mime="application/json")
    st.download_button("Download entities CSV",
        pd.DataFrame(report["entities"]).to_csv(index=False),
        file_name="shadow_entities.csv",mime="text/csv")
    st.download_button("Download cases CSV",
        pd.DataFrame(report["cases"]).to_csv(index=False),
        file_name="shadow_cases.csv",mime="text/csv")

elif page=="Data Management":
    header("Data Management","Review the underlying demonstration dataset")
    ents=api("/api/entities")
    events=api("/api/events")
    connections=api("/api/connections")
    st.subheader("Entities")
    st.dataframe(pd.DataFrame(ents),use_container_width=True,hide_index=True)
    st.subheader("Connections")
    st.dataframe(pd.DataFrame(connections),use_container_width=True,hide_index=True)
    st.subheader("Events")
    st.dataframe(pd.DataFrame(events),use_container_width=True,hide_index=True)

st.divider()
st.caption("SHADOW Intelligence Platform • Local demonstration • Synthetic data only")
