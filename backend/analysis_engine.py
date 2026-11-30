import networkx as nx
from .database import rows

def build_graph():
    G = nx.Graph()
    entities = rows("SELECT * FROM entities")
    links = rows("SELECT * FROM connections")

    for e in entities:
        G.add_node(e["id"], name=e["name"], category=e["category"], risk=e["risk"])

    for link in links:
        G.add_edge(link["source"], link["target"],
                   relationship=link["relationship"],
                   weight=link["weight"])
    return G

def network_summary():
    G = build_graph()
    if not G.nodes:
        return {"nodes":0,"edges":0,"density":0,"components":0}
    return {
        "nodes":G.number_of_nodes(),
        "edges":G.number_of_edges(),
        "density":round(nx.density(G),3),
        "components":nx.number_connected_components(G)
    }

def communities():
    G = build_graph()
    if not G.nodes:
        return []
    groups = list(nx.community.greedy_modularity_communities(G))
    return [
        {"community":i+1,"members":[G.nodes[n]["name"] for n in group],
         "size":len(group)}
        for i,group in enumerate(groups)
    ]

def anomalies():
    G = build_graph()
    output = []
    for node in G.nodes:
        degree = G.degree(node)
        if degree >= 3:
            output.append({
                "entity":G.nodes[node]["name"],
                "connections":degree,
                "indicator":"High connectivity",
                "note":"Requires human review; not proof of wrongdoing."
            })
    return output
