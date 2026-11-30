from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from .database import init_db, rows, execute
from .analysis_engine import network_summary, communities, anomalies, build_graph

app = FastAPI(
    title="SHADOW Intelligence API",
    description="Synthetic network analysis and investigation management API",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501","http://127.0.0.1:8501"],
    allow_methods=["*"],
    allow_headers=["*"]
)

@app.on_event("startup")
def startup():
    init_db()

class EntityInput(BaseModel):
    name: str
    category: str = "Person"
    risk: str = "Low"
    description: str = ""

class CaseInput(BaseModel):
    title: str
    status: str = "Open"
    priority: str = "Medium"
    notes: str = ""

@app.get("/")
def root():
    return {"application":"SHADOW","status":"online","version":"1.0.0"}

@app.get("/health")
def health():
    return {"status":"healthy"}

@app.get("/api/dashboard")
def dashboard():
    entities = rows("SELECT * FROM entities")
    cases = rows("SELECT * FROM cases")
    events = rows("SELECT * FROM events")
    summary = network_summary()
    return {
        "entities":len(entities),
        "connections":summary["edges"],
        "communities":len(communities()),
        "cases":len(cases),
        "open_cases":sum(c["status"]=="Open" for c in cases),
        "events":len(events),
        "network":summary
    }

@app.get("/api/entities")
def get_entities():
    return rows("SELECT * FROM entities ORDER BY id DESC")

@app.post("/api/entities")
def add_entity(item: EntityInput):
    if not item.name.strip():
        raise HTTPException(400,"Entity name is required")
    entity_id = execute(
        "INSERT INTO entities(name,category,risk,description) VALUES(?,?,?,?)",
        (item.name,item.category,item.risk,item.description)
    )
    return {"id":entity_id,"message":"Entity created"}

@app.delete("/api/entities/{entity_id}")
def delete_entity(entity_id: int):
    execute("DELETE FROM connections WHERE source=? OR target=?",(entity_id,entity_id))
    execute("DELETE FROM entities WHERE id=?",(entity_id,))
    return {"message":"Entity deleted"}

@app.get("/api/connections")
def get_connections():
    return rows("""
        SELECT c.*,a.name AS source_name,b.name AS target_name
        FROM connections c
        LEFT JOIN entities a ON a.id=c.source
        LEFT JOIN entities b ON b.id=c.target
    """)

@app.get("/api/network")
def network():
    G = build_graph()
    return {
        "nodes":[
            {"id":n,"name":G.nodes[n]["name"],
             "category":G.nodes[n]["category"],"risk":G.nodes[n]["risk"]}
            for n in G.nodes
        ],
        "edges":[
            {"source":a,"target":b,"weight":d["weight"],
             "relationship":d["relationship"]}
            for a,b,d in G.edges(data=True)
        ]
    }

@app.get("/api/communities")
def get_communities():
    return communities()

@app.get("/api/anomalies")
def get_anomalies():
    return anomalies()

@app.get("/api/events")
def get_events():
    return rows("SELECT * FROM events ORDER BY event_date")

@app.get("/api/cases")
def get_cases():
    return rows("SELECT * FROM cases ORDER BY id DESC")

@app.post("/api/cases")
def create_case(item: CaseInput):
    case_id = execute(
        "INSERT INTO cases(title,status,priority,notes) VALUES(?,?,?,?)",
        (item.title,item.status,item.priority,item.notes)
    )
    return {"id":case_id,"message":"Case created"}

@app.get("/api/reports")
def report():
    return {
        "dashboard":dashboard(),
        "entities":get_entities(),
        "connections":get_connections(),
        "communities":get_communities(),
        "anomalies":get_anomalies(),
        "events":get_events(),
        "cases":get_cases()
    }
