from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from .database import init_db, rows, execute
from .analysis_engine import (
    network_summary, communities, anomalies, build_graph
)
from .intelligence import analyze_network, find_relationship_path
from .pcap_pipeline import (
    list_captures, import_capture, list_evidence,
    evidence_summary, get_packets
)

app = FastAPI(
    title="SHADOW Intelligence API",
    description="Local cyber investigation and PCAP evidence API",
    version="1.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501",
        "http://localhost:8502",
        "http://127.0.0.1:8502"
    ],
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
    return {
        "application": "SHADOW",
        "status": "online",
        "version": "1.1.0"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.get("/api/dashboard")
def dashboard():
    entities = rows("SELECT * FROM entities")
    cases = rows("SELECT * FROM cases")
    events = rows("SELECT * FROM events")
    summary = network_summary()
    evidence_count = rows("SELECT COUNT(*) AS total FROM evidence")[0]["total"]

    return {
        "entities": len(entities),
        "connections": summary["edges"],
        "communities": len(communities()),
        "cases": len(cases),
        "open_cases": sum(c["status"] == "Open" for c in cases),
        "events": len(events),
        "evidence_files": evidence_count,
        "network": summary
    }


@app.get("/api/entities")
def get_entities():
    return rows("SELECT * FROM entities ORDER BY id DESC")


@app.post("/api/entities")
def add_entity(item: EntityInput):
    if not item.name.strip():
        raise HTTPException(400, "Entity name is required")

    entity_id = execute(
        """
        INSERT INTO entities(name,category,risk,description)
        VALUES(?,?,?,?)
        """,
        (item.name, item.category, item.risk, item.description)
    )

    return {"id": entity_id, "message": "Entity created"}


@app.delete("/api/entities/{entity_id}")
def delete_entity(entity_id: int):
    execute(
        "DELETE FROM connections WHERE source=? OR target=?",
        (entity_id, entity_id)
    )
    execute("DELETE FROM entities WHERE id=?", (entity_id,))
    return {"message": "Entity deleted"}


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
    graph = build_graph()

    return {
        "nodes": [
            {
                "id": node,
                "name": graph.nodes[node]["name"],
                "category": graph.nodes[node]["category"],
                "risk": graph.nodes[node]["risk"]
            }
            for node in graph.nodes
        ],
        "edges": [
            {
                "source": source,
                "target": target,
                "weight": data["weight"],
                "relationship": data["relationship"]
            }
            for source, target, data in graph.edges(data=True)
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
        (item.title, item.status, item.priority, item.notes)
    )
    return {"id": case_id, "message": "Case created"}


@app.get("/api/reports")
def report():
    return {
        "dashboard": dashboard(),
        "entities": get_entities(),
        "connections": get_connections(),
        "communities": get_communities(),
        "anomalies": get_anomalies(),
        "events": get_events(),
        "cases": get_cases(),
        "evidence": list_evidence()
    }


@app.get("/api/intelligence")
def intelligence_analysis():
    try:
        return analyze_network()
    except Exception as exc:
        raise HTTPException(
            500, f"Intelligence analysis failed: {str(exc)}"
        )


@app.get("/api/intelligence/path")
def intelligence_path(entity_a: str, entity_b: str):
    try:
        return find_relationship_path(entity_a, entity_b)
    except Exception as exc:
        raise HTTPException(
            500, f"Path analysis failed: {str(exc)}"
        )


# ---------------- PCAP EVIDENCE API ----------------

@app.get("/api/pcap/captures")
def pcap_captures():
    try:
        return list_captures()
    except Exception as exc:
        raise HTTPException(500, str(exc))


@app.post("/api/pcap/import/{filename}")
def pcap_import(filename: str):
    try:
        return import_capture(filename)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        raise HTTPException(500, f"PCAP import failed: {str(exc)}")


@app.get("/api/pcap/evidence")
def pcap_evidence():
    return list_evidence()


@app.get("/api/pcap/evidence/{evidence_id}/summary")
def pcap_summary(evidence_id: int):
    result = evidence_summary(evidence_id)

    if result is None:
        raise HTTPException(404, "Evidence record not found.")

    return result


@app.get("/api/pcap/evidence/{evidence_id}/packets")
def pcap_packets(
    evidence_id: int,
    limit: int = 100,
    offset: int = 0
):
    if not rows(
        "SELECT id FROM evidence WHERE id=?",
        (evidence_id,)
    ):
        raise HTTPException(404, "Evidence record not found.")

    return get_packets(evidence_id, limit, offset)
