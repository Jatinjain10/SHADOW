import networkx as nx
from .database import rows


def build_intelligence_graph():
    G = nx.Graph()

    entities = rows("SELECT * FROM entities")
    connections = rows("SELECT * FROM connections")

    for entity in entities:
        G.add_node(
            entity["id"],
            name=entity["name"],
            category=entity.get("category", "Unknown"),
            risk=entity.get("risk", "Unclassified")
        )

    for connection in connections:
        source = connection["source"]
        target = connection["target"]

        if source in G and target in G:
            G.add_edge(
                source,
                target,
                relationship=connection.get("relationship", "Unknown"),
                weight=float(connection.get("weight") or 1)
            )

    return G


def analyze_network():
    G = build_intelligence_graph()

    if not G.number_of_nodes():
        return {
            "summary": {},
            "rankings": [],
            "communities": [],
            "indicators": []
        }

    degree = nx.degree_centrality(G)
    betweenness = nx.betweenness_centrality(G, normalized=True)
    closeness = nx.closeness_centrality(G)

    try:
        pagerank = nx.pagerank(G, weight="weight")
    except Exception:
        pagerank = {node: 0 for node in G.nodes}

    rankings = []

    for node in G.nodes:
        rankings.append({
            "entity": G.nodes[node]["name"],
            "entity_id": node,
            "connections": G.degree(node),
            "degree_centrality": round(degree[node], 4),
            "betweenness_centrality": round(betweenness[node], 4),
            "closeness_centrality": round(closeness[node], 4),
            "pagerank": round(pagerank[node], 4),
            "category": G.nodes[node]["category"]
        })

    rankings.sort(
        key=lambda x: x["betweenness_centrality"],
        reverse=True
    )

    try:
        groups = list(nx.community.greedy_modularity_communities(G))
    except Exception:
        groups = [{node} for node in G.nodes]

    communities = []

    for index, group in enumerate(groups, 1):
        communities.append({
            "community": index,
            "size": len(group),
            "members": [
                G.nodes[node]["name"] for node in group
            ]
        })

    indicators = []

    average_degree = sum(dict(G.degree()).values()) / G.number_of_nodes()

    for node in G.nodes:
        connections = G.degree(node)

        if connections >= max(3, average_degree * 1.5):
            indicators.append({
                "entity": G.nodes[node]["name"],
                "entity_id": node,
                "indicator": "Higher-than-average connectivity",
                "observed_connections": connections,
                "explanation": (
                    "This entity has more recorded relationships "
                    "than the network average."
                ),
                "assessment": "Investigative lead — human review required."
            })

    return {
        "summary": {
            "entities": G.number_of_nodes(),
            "connections": G.number_of_edges(),
            "density": round(nx.density(G), 4),
            "components": nx.number_connected_components(G),
            "communities": len(communities)
        },
        "rankings": rankings,
        "communities": communities,
        "indicators": indicators
    }


def find_relationship_path(entity_a, entity_b):
    G = build_intelligence_graph()

    matches_a = [
        node for node in G.nodes
        if G.nodes[node]["name"].lower() == entity_a.lower()
    ]

    matches_b = [
        node for node in G.nodes
        if G.nodes[node]["name"].lower() == entity_b.lower()
    ]

    if not matches_a or not matches_b:
        return {"found": False, "message": "Entity not found."}

    source = matches_a[0]
    target = matches_b[0]

    try:
        path = nx.shortest_path(G, source, target)

        details = []

        for node in path:
            details.append({
                "id": node,
                "name": G.nodes[node]["name"]
            })

        relationships = []

        for i in range(len(path) - 1):
            edge = G.edges[path[i], path[i + 1]]

            relationships.append({
                "source": G.nodes[path[i]]["name"],
                "target": G.nodes[path[i + 1]]["name"],
                "relationship": edge.get("relationship", "Unknown")
            })

        return {
            "found": True,
            "path_length": len(path) - 1,
            "entities": details,
            "relationships": relationships
        }

    except nx.NetworkXNoPath:
        return {
            "found": False,
            "message": "No recorded relationship path exists."
        }
