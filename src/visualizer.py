"""
Visualization Module for Cyber-Event Graphs and Node Centrality Metrics.

Produces:
  1. attack_graph.png — Color-coded entity graph highlighting suspicious/attack edges
  2. centrality_dashboard.png — Top nodes ranked by Betweenness Centrality and PageRank
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import networkx as nx
import pandas as pd


NODE_COLORS: Dict[str, str] = {
    "User": "#3B82F6",       # Blue
    "Host": "#10B981",       # Emerald
    "IPAddress": "#F59E0B",  # Amber
    "Process": "#8B5CF6",    # Purple
    "File": "#EC4899",       # Pink
    "Service": "#64748B",    # Slate
    "Entity": "#94A3B8",
}


def plot_attack_graph(
    graph: nx.MultiDiGraph,
    output_path: str | Path,
    highlighted_nodes: List[str] | None = None,
) -> Path:
    """Render and save a visual diagram of the cyber-event graph."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    simple = nx.DiGraph()
    for n, d in graph.nodes(data=True):
        simple.add_node(n, **d)
    for u, v, d in graph.edges(data=True):
        sev = d.get("severity", "info")
        if not simple.has_edge(u, v):
            simple.add_edge(u, v, severity=sev)
        elif sev in ("high", "critical"):
            simple[u][v]["severity"] = sev

    plt.figure(figsize=(15, 10), dpi=160)
    pos = nx.spring_layout(simple, k=1.15, seed=42, iterations=80)

    highlighted_set = set(highlighted_nodes or [])
    node_colors = []
    node_sizes = []
    for n, d in simple.nodes(data=True):
        ntype = str(d.get("node_type", "Entity"))
        node_colors.append(NODE_COLORS.get(ntype, "#94A3B8"))
        node_sizes.append(950 if n in highlighted_set else 550)

    normal_edges = [
        (u, v) for u, v, d in simple.edges(data=True) if d.get("severity", "info") == "info"
    ]
    suspicious_edges = [
        (u, v) for u, v, d in simple.edges(data=True) if d.get("severity", "info") != "info"
    ]

    nx.draw_networkx_edges(
        simple, pos, edgelist=normal_edges, edge_color="#CBD5E1", alpha=0.75, arrows=True, arrowsize=12
    )
    nx.draw_networkx_edges(
        simple, pos, edgelist=suspicious_edges, edge_color="#EF4444", width=2.2, alpha=0.95, arrows=True, arrowsize=15
    )
    nx.draw_networkx_nodes(
        simple, pos, node_color=node_colors, node_size=node_sizes, edgecolors="#1E293B", linewidths=1.2
    )

    labels = {n: str(d.get("label", n)) for n, d in simple.nodes(data=True)}
    nx.draw_networkx_labels(simple, pos, labels=labels, font_size=7.5, font_weight="bold")

    legend_handles = [
        mpatches.Patch(color=color, label=ntype)
        for ntype, color in NODE_COLORS.items()
        if ntype != "Entity"
    ]
    legend_handles.append(mpatches.Patch(color="#EF4444", label="Suspicious / Alert Edge"))
    plt.legend(handles=legend_handles, loc="upper left", frameon=True, fontsize=8.5)

    plt.title("Temporal Cyber-Event Graph & Suspicious Attack Paths", fontsize=14, fontweight="bold", pad=12)
    plt.axis("off")
    plt.tight_layout()
    plt.savefig(out, bbox_inches="tight")
    plt.close()
    return out


def plot_centrality_dashboard(features_df: pd.DataFrame, output_path: str | Path, top_n: int = 10) -> Path:
    """Render a two-panel horizontal bar chart of top entities by centrality & PageRank."""
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)

    top_betw = features_df.nlargest(top_n, "betweenness_centrality").iloc[::-1]
    top_pr = features_df.nlargest(top_n, "pagerank").iloc[::-1]

    fig, axes = plt.subplots(1, 2, figsize=(14, 6), dpi=160)

    axes[0].barh(top_betw["node_id"], top_betw["betweenness_centrality"], color="#3B82F6")
    axes[0].set_title(f"Top {top_n} Entities by Betweenness Centrality", fontsize=11, fontweight="bold")
    axes[0].set_xlabel("Betweenness Centrality")
    axes[0].grid(axis="x", linestyle="--", alpha=0.4)

    axes[1].barh(top_pr["node_id"], top_pr["pagerank"], color="#8B5CF6")
    axes[1].set_title(f"Top {top_n} Entities by PageRank", fontsize=11, fontweight="bold")
    axes[1].set_xlabel("PageRank Score")
    axes[1].grid(axis="x", linestyle="--", alpha=0.4)

    plt.suptitle("Graph Structural Feature Analytics (Objective 6)", fontsize=13, fontweight="bold", y=1.02)
    plt.tight_layout()
    plt.savefig(out, bbox_inches="tight")
    plt.close()
    return out
