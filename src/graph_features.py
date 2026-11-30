"""
Objective 6: Calculate Graph Features (Degree, Centrality, Community Membership, Path Length).

Computes structural and topological metrics for every node in the cyber-event graph
and exports a ranked feature table to CSV for downstream ML/GNN or SOC triage.
"""

from __future__ import annotations

from typing import Dict, List

import networkx as nx
import pandas as pd


class GraphFeatureExtractor:
    """Computes degree, centrality, community, and path-length features."""

    def __init__(self, graph: nx.MultiDiGraph) -> None:
        self.graph = graph
        self.simple_directed = self._build_simple_directed()
        self.simple_undirected = self.simple_directed.to_undirected()

    def _build_simple_directed(self) -> nx.DiGraph:
        g = nx.DiGraph()
        for n, data in self.graph.nodes(data=True):
            g.add_node(n, **data)
        for u, v in self.graph.edges():
            if g.has_edge(u, v):
                g[u][v]["weight"] += 1
            else:
                g.add_edge(u, v, weight=1)
        return g

    def extract_node_features(self) -> pd.DataFrame:
        """
        Compute per-node features:
          - in_degree, out_degree, total_degree
          - degree_centrality, betweenness_centrality, closeness_centrality, pagerank
          - community_id (greedy modularity on undirected projection)
          - min_distance_from_external_ip (shortest path length from any external IP)
        """
        deg_cent = nx.degree_centrality(self.simple_directed)
        betw_cent = nx.betweenness_centrality(self.simple_directed, normalized=True)
        close_cent = nx.closeness_centrality(self.simple_directed)
        pagerank = nx.pagerank(self.simple_directed, alpha=0.85)

        community_map = self._compute_communities()
        ext_distances = self._min_distance_from_external()

        rows: List[Dict] = []
        for node_id, data in self.simple_directed.nodes(data=True):
            in_deg = self.graph.in_degree(node_id)
            out_deg = self.graph.out_degree(node_id)
            rows.append({
                "node_id": node_id,
                "node_type": data.get("node_type", "Unknown"),
                "label": data.get("label", node_id),
                "in_degree": in_deg,
                "out_degree": out_deg,
                "total_degree": in_deg + out_deg,
                "degree_centrality": round(float(deg_cent.get(node_id, 0.0)), 4),
                "betweenness_centrality": round(float(betw_cent.get(node_id, 0.0)), 4),
                "closeness_centrality": round(float(close_cent.get(node_id, 0.0)), 4),
                "pagerank": round(float(pagerank.get(node_id, 0.0)), 4),
                "community_id": community_map.get(node_id, -1),
                "min_hops_from_external": ext_distances.get(node_id, -1),
            })

        df = pd.DataFrame(rows)
        df = df.sort_values(
            by=["betweenness_centrality", "pagerank", "total_degree"],
            ascending=[False, False, False],
        ).reset_index(drop=True)
        return df

    def _compute_communities(self) -> Dict[str, int]:
        """Assign community IDs using greedy modularity communities."""
        if self.simple_undirected.number_of_edges() == 0:
            return {n: idx for idx, n in enumerate(self.simple_undirected.nodes())}

        communities = nx.community.greedy_modularity_communities(self.simple_undirected)
        mapping: Dict[str, int] = {}
        for cid, comm in enumerate(communities):
            for node_id in comm:
                mapping[node_id] = cid
        return mapping

    def _min_distance_from_external(self) -> Dict[str, int]:
        """Compute shortest directed path length from any external IP node."""
        external_ips = [
            n for n, d in self.graph.nodes(data=True)
            if d.get("node_type") == "IPAddress" and not bool(d.get("is_internal", True))
        ]
        min_dist: Dict[str, int] = {}
        for ext in external_ips:
            lengths = nx.single_source_shortest_path_length(self.simple_directed, ext)
            for target, dist in lengths.items():
                if target not in min_dist or dist < min_dist[target]:
                    min_dist[target] = int(dist)
        return min_dist

    def global_graph_metrics(self) -> Dict[str, object]:
        """Compute graph-wide structural metrics including path lengths and components."""
        num_components = nx.number_weakly_connected_components(self.simple_directed)
        largest_cc = max(nx.weakly_connected_components(self.simple_directed), key=len)
        sub_undirected = self.simple_undirected.subgraph(largest_cc)
        avg_shortest_path = (
            round(float(nx.average_shortest_path_length(sub_undirected)), 4)
            if len(sub_undirected) > 1
            else 0.0
        )
        diameter = int(nx.diameter(sub_undirected)) if len(sub_undirected) > 1 else 0
        density = round(float(nx.density(self.simple_directed)), 4)

        return {
            "num_nodes": self.simple_directed.number_of_nodes(),
            "num_edges": self.graph.number_of_edges(),
            "density": density,
            "weakly_connected_components": num_components,
            "largest_component_size": len(largest_cc),
            "avg_shortest_path_length_lcc": avg_shortest_path,
            "diameter_lcc": diameter,
        }
