"""
Objective 5: Graph Traversal Techniques for Identifying Suspicious Relationships.

Implements:
  - Chronologically valid attack path discovery (DFS/BFS with temporal ordering)
  - Lateral movement chain detection across internal hosts
  - Suspicious process execution tree traversal
  - k-hop blast-radius neighborhood extraction around alerted entities
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Dict, List, Set

import networkx as nx


@dataclass
class AttackPath:
    """Represents a discovered suspicious path across the cyber-event graph."""

    source: str
    target: str
    nodes: List[str]
    edge_types: List[str]
    timestamps: List[str]
    hop_count: int
    temporally_ordered: bool
    risk_indicators: List[str]

    def to_dict(self) -> Dict:
        return asdict(self)


class SuspiciousGraphTraverser:
    """Applies graph traversal algorithms to surface suspicious relationships."""

    def __init__(self, graph: nx.MultiDiGraph) -> None:
        self.graph = graph

    def _to_simple_digraph(self) -> nx.DiGraph:
        """Collapse MultiDiGraph into a simple DiGraph retaining earliest/highest-severity edge."""
        simple = nx.DiGraph()
        for n, data in self.graph.nodes(data=True):
            simple.add_node(n, **data)

        for u, v, data in self.graph.edges(data=True):
            ts = str(data.get("timestamp", ""))
            etype = str(data.get("edge_type", ""))
            sev = str(data.get("severity", "info"))
            if not simple.has_edge(u, v):
                simple.add_edge(u, v, timestamp=ts, edge_type=etype, severity=sev)
            else:
                # Prefer higher severity or earlier timestamp
                existing_sev = simple[u][v].get("severity", "info")
                rank = {"info": 0, "medium": 1, "high": 2, "critical": 3}
                if rank.get(sev, 0) > rank.get(existing_sev, 0):
                    simple[u][v].update({"timestamp": ts, "edge_type": etype, "severity": sev})
        return simple

    def find_attack_paths(self, max_depth: int = 7) -> List[AttackPath]:
        """
        Discover directed paths from untrusted/external IPs to critical hosts or sensitive files.
        Checks temporal ordering (t_1 <= t_2 <= ... <= t_k) along each path.
        """
        simple = self._to_simple_digraph()

        entry_nodes = [
            n for n, d in self.graph.nodes(data=True)
            if d.get("node_type") == "IPAddress" and not bool(d.get("is_internal", True))
        ]
        target_nodes = [
            n for n, d in self.graph.nodes(data=True)
            if (d.get("node_type") == "Host" and d.get("criticality") == "high")
            or (d.get("node_type") == "File" and d.get("sensitivity") in ("high", "critical"))
        ]

        discovered: List[AttackPath] = []
        for src in entry_nodes:
            for dst in target_nodes:
                if src == dst:
                    continue
                for path in nx.all_simple_paths(simple, source=src, target=dst, cutoff=max_depth):
                    edge_types: List[str] = []
                    timestamps: List[str] = []
                    indicators: List[str] = []

                    for idx in range(len(path) - 1):
                        u, v = path[idx], path[idx + 1]
                        edata = simple[u][v]
                        edge_types.append(str(edata.get("edge_type", "")))
                        timestamps.append(str(edata.get("timestamp", "")))
                        if edata.get("severity") in ("medium", "high", "critical"):
                            indicators.append(f"{u} -> {v} ({edata.get('severity')})")

                    temporally_ordered = self._is_non_decreasing(timestamps)
                    discovered.append(
                        AttackPath(
                            source=src,
                            target=dst,
                            nodes=path,
                            edge_types=edge_types,
                            timestamps=timestamps,
                            hop_count=len(path) - 1,
                            temporally_ordered=temporally_ordered,
                            risk_indicators=indicators,
                        )
                    )

        # Sort temporally valid paths first, then by number of risk indicators
        discovered.sort(
            key=lambda p: (not p.temporally_ordered, -len(p.risk_indicators), p.hop_count)
        )
        return discovered

    def detect_lateral_movement(self, min_hops: int = 2) -> List[Dict]:
        """
        Traverse Host -> Host CONNECTION edges to detect multi-hop lateral movement
        between internal hosts.
        """
        host_graph = nx.DiGraph()
        for u, v, data in self.graph.edges(data=True):
            if (
                data.get("edge_type") == "CONNECTION"
                and self.graph.nodes[u].get("node_type") == "Host"
                and self.graph.nodes[v].get("node_type") == "Host"
                and self.graph.nodes[v].get("criticality") != "external"
            ):
                host_graph.add_edge(
                    u,
                    v,
                    timestamp=data.get("timestamp", ""),
                    service=data.get("service", ""),
                )

        chains: List[Dict] = []
        nodes = list(host_graph.nodes())
        for src in nodes:
            for dst in nodes:
                if src == dst:
                    continue
                for path in nx.all_simple_paths(host_graph, src, dst, cutoff=5):
                    if len(path) - 1 >= min_hops:
                        timestamps = [
                            host_graph[path[i]][path[i + 1]]["timestamp"]
                            for i in range(len(path) - 1)
                        ]
                        services = [
                            host_graph[path[i]][path[i + 1]]["service"]
                            for i in range(len(path) - 1)
                        ]
                        if self._is_non_decreasing(timestamps):
                            chains.append({
                                "path": path,
                                "hops": len(path) - 1,
                                "services": services,
                                "timestamps": timestamps,
                            })
        return chains

    def trace_suspicious_execution_chains(self) -> List[Dict]:
        """
        Trace User -> Process -> Process -> File/IP chains for high-severity
        endpoint executions.
        """
        suspicious_chains: List[Dict] = []
        for u, v, data in self.graph.edges(data=True):
            if data.get("edge_type") == "EXECUTION" and data.get("severity") in ("high", "critical"):
                # Expand 2 hops downstream from the suspicious process
                downstream = list(nx.bfs_edges(self.graph, v, depth_limit=2))
                suspicious_chains.append({
                    "actor": u,
                    "process": v,
                    "command_line": data.get("command_line", ""),
                    "timestamp": data.get("timestamp", ""),
                    "downstream_relations": [
                        {
                            "from": a,
                            "to": b,
                        }
                        for a, b in downstream
                    ],
                })
        return suspicious_chains

    def k_hop_neighborhood(self, seed_node: str, k: int = 2) -> Set[str]:
        """Return all nodes within k hops (undirected) of a flagged entity."""
        if not self.graph.has_node(seed_node):
            return set()
        undirected = self.graph.to_undirected()
        lengths = nx.single_source_shortest_path_length(undirected, seed_node, cutoff=k)
        return set(lengths.keys())

    @staticmethod
    def _is_non_decreasing(timestamps: List[str]) -> bool:
        parsed: List[datetime] = []
        for ts in timestamps:
            if not ts:
                return False
            parsed.append(datetime.fromisoformat(ts))
        return all(parsed[i] <= parsed[i + 1] for i in range(len(parsed) - 1))
