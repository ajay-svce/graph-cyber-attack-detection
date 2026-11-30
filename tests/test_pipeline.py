"""Unit and integration tests for Graph-Based Cyber Attack Detection (Objectives 1-6)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from src.data_collector import SecurityDataCollector
from src.graph_features import GraphFeatureExtractor
from src.graph_traversal import SuspiciousGraphTraverser
from src.neo4j_exporter import Neo4jGraphExporter
from src.temporal_graph import TemporalCyberGraph


class TestCyberAttackGraphPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.collector = SecurityDataCollector(data_dir=self.tmp_dir.name)
        self.logs = self.collector.generate_synthetic_dataset(overwrite=True)
        self.temporal = TemporalCyberGraph()
        self.graph = self.temporal.build_from_logs(self.logs)

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_objective_1_data_collection(self) -> None:
        summary = self.logs.summary()
        self.assertGreater(summary["auth_events"], 0)
        self.assertGreater(summary["network_events"], 0)
        self.assertGreater(summary["endpoint_events"], 0)
        self.assertGreater(summary["security_events"], 0)

    def test_objectives_2_to_4_temporal_graph(self) -> None:
        summary = self.temporal.summary()
        self.assertGreaterEqual(summary["total_nodes"], 20)
        self.assertGreaterEqual(summary["total_edges"], 25)
        for expected_type in ("User", "Host", "IPAddress", "Process", "File", "Service"):
            self.assertIn(expected_type, summary["node_types"])

        # Time-window slicing should return a subset of edges
        sliced = self.temporal.get_subgraph_by_time_window(
            start_time="2026-11-30T08:40:00",
            end_time="2026-11-30T09:15:00",
        )
        self.assertGreater(sliced.number_of_edges(), 0)
        self.assertLess(sliced.number_of_edges(), self.graph.number_of_edges())

    def test_objective_5_graph_traversal(self) -> None:
        traverser = SuspiciousGraphTraverser(self.graph)
        paths = traverser.find_attack_paths(max_depth=7)
        self.assertGreater(len(paths), 0)
        self.assertTrue(any(p.temporally_ordered for p in paths))

        lateral = traverser.detect_lateral_movement(min_hops=2)
        self.assertGreater(len(lateral), 0)

        exec_chains = traverser.trace_suspicious_execution_chains()
        self.assertGreater(len(exec_chains), 0)

        neighborhood = traverser.k_hop_neighborhood("user:jsmith", k=2)
        self.assertIn("host:web-srv-01", neighborhood)

    def test_objective_6_graph_features(self) -> None:
        extractor = GraphFeatureExtractor(self.graph)
        df = extractor.extract_node_features()
        for col in (
            "in_degree",
            "out_degree",
            "total_degree",
            "degree_centrality",
            "betweenness_centrality",
            "closeness_centrality",
            "pagerank",
            "community_id",
            "min_hops_from_external",
        ):
            self.assertIn(col, df.columns)

        metrics = extractor.global_graph_metrics()
        self.assertGreater(metrics["avg_shortest_path_length_lcc"], 0)
        self.assertGreater(metrics["diameter_lcc"], 0)

    def test_neo4j_cypher_export(self) -> None:
        exporter = Neo4jGraphExporter(self.graph)
        cypher_path = Path(self.tmp_dir.name) / "import_graph.cypher"
        exporter.export_cypher_file(cypher_path)
        content = cypher_path.read_text(encoding="utf-8")
        self.assertIn("MERGE (n:Entity:User", content)
        self.assertIn("MERGE (a)-[r:LOGIN", content)


if __name__ == "__main__":
    unittest.main()
