"""
Neo4j Integration & Cypher Export Module.

Generates idempotent Cypher MERGE statements to load the temporal cyber-event graph
into Neo4j Desktop / Neo4j AuraDB, and optionally pushes directly via the neo4j
Python driver when connection credentials are provided.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

import networkx as nx


class Neo4jGraphExporter:
    """Exports a NetworkX cyber-event graph to Cypher scripts or a live Neo4j instance."""

    def __init__(self, graph: nx.MultiDiGraph) -> None:
        self.graph = graph

    def generate_cypher_statements(self) -> List[str]:
        """Generate Cypher MERGE statements for all nodes and relationships."""
        statements: List[str] = [
            "// Auto-generated Neo4j Cypher script for Graph-Based Cyber Attack Detection",
            "// Constraints for fast entity lookups",
            "CREATE CONSTRAINT entity_id_unique IF NOT EXISTS FOR (n:Entity) REQUIRE n.node_id IS UNIQUE;",
        ]

        for node_id, data in self.graph.nodes(data=True):
            ntype = str(data.get("node_type", "Entity"))
            props = {k: v for k, v in data.items() if k != "node_type"}
            props["node_id"] = node_id
            props_str = self._to_cypher_map(props)
            statements.append(
                f"MERGE (n:Entity:{ntype} {{node_id: {json.dumps(node_id)}}}) SET n += {props_str};"
            )

        for u, v, _, data in self.graph.edges(keys=True, data=True):
            etype = str(data.get("edge_type", "RELATED_TO"))
            props = dict(data)
            props_str = self._to_cypher_map(props)
            statements.append(
                f"MATCH (a:Entity {{node_id: {json.dumps(u)}}}), (b:Entity {{node_id: {json.dumps(v)}}}) "
                f"MERGE (a)-[r:{etype} {{event_id: {json.dumps(str(data.get('event_id', '')))}}}]->(b) "
                f"SET r += {props_str};"
            )

        return statements

    def export_cypher_file(self, output_path: str | Path) -> Path:
        """Write Cypher statements to a .cypher file."""
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        statements = self.generate_cypher_statements()
        path.write_text("\n".join(statements) + "\n", encoding="utf-8")
        return path

    def push_to_neo4j(self, uri: str, username: str, password: str) -> int:
        """Optionally execute generated statements against a running Neo4j database."""
        try:
            from neo4j import GraphDatabase
        except ImportError as exc:
            raise ImportError(
                "The 'neo4j' Python package is required for live database ingestion. "
                "Install it with `pip install neo4j`."
            ) from exc

        statements = [
            s for s in self.generate_cypher_statements() if not s.strip().startswith("//")
        ]
        driver = GraphDatabase.driver(uri, auth=(username, password))
        executed = 0
        with driver.session() as session:
            for stmt in statements:
                session.run(stmt)
                executed += 1
        driver.close()
        return executed

    @staticmethod
    def _to_cypher_map(props: dict) -> str:
        pairs = []
        for k, v in props.items():
            if v is None:
                continue
            pairs.append(f"{k}: {json.dumps(v)}")
        return "{ " + ", ".join(pairs) + " }"
