"""
End-to-End Pipeline for Graph-Based Cyber Attack Detection (Objectives 1-6).

Usage:
    python main.py
    python main.py --data-dir data --output-dir outputs
    python main.py --neo4j-uri bolt://localhost:7687 --neo4j-user neo4j --neo4j-password secret
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.data_collector import SecurityDataCollector
from src.graph_features import GraphFeatureExtractor
from src.graph_traversal import SuspiciousGraphTraverser
from src.neo4j_exporter import Neo4jGraphExporter
from src.temporal_graph import TemporalCyberGraph
from src.visualizer import plot_attack_graph, plot_centrality_dashboard


def run_pipeline(
    data_dir: str = "data",
    output_dir: str = "outputs",
    neo4j_uri: str | None = None,
    neo4j_user: str = "neo4j",
    neo4j_password: str | None = None,
) -> None:
    out_path = Path(output_dir)
    reports_dir = out_path / "reports"
    viz_dir = out_path / "visualizations"
    neo4j_dir = out_path / "neo4j"
    for d in (reports_dir, viz_dir, neo4j_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Objective 1: Collect authentication, network, endpoint, and security-event data
    collector = SecurityDataCollector(data_dir=data_dir)
    logs = collector.generate_synthetic_dataset(overwrite=True)
    print("[Objective 1] Collected telemetry:", logs.summary())

    # Objectives 2, 3, 4: Define entities/relationships & construct temporal cyber-event graph
    temporal_graph = TemporalCyberGraph()
    graph = temporal_graph.build_from_logs(logs)
    print("[Objectives 2-4] Temporal graph summary:", temporal_graph.summary())

    # Objective 5: Graph traversal for suspicious relationships & attack paths
    traverser = SuspiciousGraphTraverser(graph)
    attack_paths = traverser.find_attack_paths(max_depth=7)
    lateral_chains = traverser.detect_lateral_movement(min_hops=2)
    exec_chains = traverser.trace_suspicious_execution_chains()

    traversal_report = {
        "attack_paths": [p.to_dict() for p in attack_paths],
        "lateral_movement_chains": lateral_chains,
        "suspicious_execution_chains": exec_chains,
    }
    with open(reports_dir / "suspicious_paths.json", "w", encoding="utf-8") as f:
        json.dump(traversal_report, f, indent=2)
    print(
        f"[Objective 5] Found {len(attack_paths)} attack paths, "
        f"{len(lateral_chains)} lateral movement chains, "
        f"{len(exec_chains)} suspicious execution chains."
    )

    # Objective 6: Calculate graph features (degree, centrality, community, path length)
    extractor = GraphFeatureExtractor(graph)
    features_df = extractor.extract_node_features()
    global_metrics = extractor.global_graph_metrics()

    features_df.to_csv(reports_dir / "node_features.csv", index=False)
    with open(reports_dir / "global_metrics.json", "w", encoding="utf-8") as f:
        json.dump(global_metrics, f, indent=2)
    print("[Objective 6] Global graph metrics:", global_metrics)

    # Neo4j Cypher export (and optional live push)
    exporter = Neo4jGraphExporter(graph)
    cypher_file = exporter.export_cypher_file(neo4j_dir / "import_graph.cypher")
    print(f"[Neo4j] Exported Cypher script to {cypher_file}")

    if neo4j_uri and neo4j_password:
        count = exporter.push_to_neo4j(neo4j_uri, neo4j_user, neo4j_password)
        print(f"[Neo4j] Executed {count} Cypher statements on {neo4j_uri}")

    # Visualizations
    highlighted = set()
    for p in attack_paths[:3]:
        highlighted.update(p.nodes)
    plot_attack_graph(graph, viz_dir / "attack_graph.png", highlighted_nodes=list(highlighted))
    plot_centrality_dashboard(features_df, viz_dir / "centrality_dashboard.png", top_n=10)
    print(f"[Visualizations] Saved PNGs to {viz_dir}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Graph-Based Cyber Attack Detection Pipeline")
    parser.add_argument("--data-dir", default="data", help="Directory for telemetry CSVs")
    parser.add_argument("--output-dir", default="outputs", help="Directory for reports and plots")
    parser.add_argument("--neo4j-uri", default=None, help="Optional Neo4j Bolt URI")
    parser.add_argument("--neo4j-user", default="neo4j", help="Neo4j username")
    parser.add_argument("--neo4j-password", default=None, help="Neo4j password")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    run_pipeline(
        data_dir=args.data_dir,
        output_dir=args.output_dir,
        neo4j_uri=args.neo4j_uri,
        neo4j_user=args.neo4j_user,
        neo4j_password=args.neo4j_password,
    )
