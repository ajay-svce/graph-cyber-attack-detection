"""
Objective 4: Construct a Temporal Cyber-Event Graph from Security Logs.

Builds a NetworkX MultiDiGraph where nodes represent cybersecurity entities
(User, Host, IPAddress, Process, File, Service) and directed edges represent
timestamped relationships (LOGIN, CONNECTION, EXECUTION, ACCESS, COMMUNICATION, ALERT).
Supports chronological time-window slicing and summary statistics.
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional, Tuple

import networkx as nx
import pandas as pd

from .data_collector import CollectedLogs
from .graph_schema import (
    EdgeType,
    GraphEdge,
    GraphNode,
    make_file_node,
    make_host_node,
    make_ip_node,
    make_process_node,
    make_service_node,
    make_user_node,
)


class TemporalCyberGraph:
    """Constructs and queries a temporal heterogeneous cyber-event graph."""

    def __init__(self) -> None:
        self.graph: nx.MultiDiGraph = nx.MultiDiGraph()

    def add_node(self, node: GraphNode) -> None:
        """Insert or update a typed entity node in the graph."""
        if not self.graph.has_node(node.node_id):
            self.graph.add_node(node.node_id, **node.to_dict())
        else:
            # Preserve existing attributes while enriching with new non-empty fields
            for k, v in node.to_dict().items():
                if v not in (None, "") and k not in self.graph.nodes[node.node_id]:
                    self.graph.nodes[node.node_id][k] = v

    def add_edge(self, edge: GraphEdge) -> None:
        """Insert a directed temporal edge."""
        self.graph.add_edge(
            edge.source_id,
            edge.target_id,
            key=edge.event_id,
            **edge.to_dict(),
        )

    def build_from_logs(self, logs: CollectedLogs) -> nx.MultiDiGraph:
        """Populate the temporal graph from all four collected telemetry sources."""
        self._ingest_auth_events(logs.auth_events)
        self._ingest_network_events(logs.network_events)
        self._ingest_endpoint_events(logs.endpoint_events)
        self._ingest_security_events(logs.security_events)
        return self.graph

    def _ingest_auth_events(self, df: pd.DataFrame) -> None:
        for _, row in df.iterrows():
            user = make_user_node(
                username=str(row["username"]),
                role=str(row.get("role", "employee")),
                privilege=str(row.get("privilege", "standard")),
            )
            ip = make_ip_node(
                ip=str(row["source_ip"]),
                is_internal=bool(row.get("is_internal", True)),
                reputation="suspicious" if not bool(row.get("is_internal", True)) else "benign",
            )
            host = make_host_node(
                hostname=str(row["target_host"]),
                criticality="high" if "db" in str(row["target_host"]) or "fin" in str(row["target_host"]) else "medium",
            )
            service = make_service_node(
                service_name=str(row["service"]),
                port=int(row["port"]),
            )
            self.add_node(user)
            self.add_node(ip)
            self.add_node(host)
            self.add_node(service)

            ts = str(row["timestamp"])
            eid = str(row["event_id"])
            status = str(row["status"])
            severity = "medium" if status == "failed" else "info"

            # IP -> User (authentication origin)
            self.add_edge(GraphEdge(
                source_id=ip.node_id,
                target_id=user.node_id,
                edge_type=EdgeType.LOGIN,
                timestamp=ts,
                event_id=f"{eid}-ip-user",
                source_log="auth",
                status=status,
                severity=severity,
                attributes={"service": str(row["service"])},
            ))
            # User -> Host (session on target host)
            self.add_edge(GraphEdge(
                source_id=user.node_id,
                target_id=host.node_id,
                edge_type=EdgeType.LOGIN,
                timestamp=ts,
                event_id=f"{eid}-user-host",
                source_log="auth",
                status=status,
                severity=severity,
                attributes={"service": str(row["service"])},
            ))
            # Host -> Service (service accessed)
            self.add_edge(GraphEdge(
                source_id=host.node_id,
                target_id=service.node_id,
                edge_type=EdgeType.CONNECTION,
                timestamp=ts,
                event_id=f"{eid}-host-svc",
                source_log="auth",
                status=status,
                severity="info",
            ))

    def _ingest_network_events(self, df: pd.DataFrame) -> None:
        for _, row in df.iterrows():
            src_host = make_host_node(
                hostname=str(row["source_host"]),
                criticality="high" if "fin" in str(row["source_host"]) or "db" in str(row["source_host"]) else "medium",
            )
            src_ip = make_ip_node(ip=str(row["source_ip"]), is_internal=True)
            is_dest_internal = bool(row.get("is_dest_internal", True))
            dst_ip = make_ip_node(
                ip=str(row["dest_ip"]),
                is_internal=is_dest_internal,
                reputation="malicious" if not is_dest_internal else "benign",
            )
            dst_host = make_host_node(
                hostname=str(row["dest_host"]),
                criticality="external" if not is_dest_internal else ("high" if "db" in str(row["dest_host"]) or "fin" in str(row["dest_host"]) else "medium"),
            )
            svc = make_service_node(
                service_name=str(row["service"]),
                port=int(row["port"]),
                protocol=str(row.get("protocol", "TCP")),
            )

            for node in (src_host, src_ip, dst_ip, dst_host, svc):
                self.add_node(node)

            ts = str(row["timestamp"])
            eid = str(row["event_id"])
            bytes_sent = int(row.get("bytes_sent", 0))
            severity = "high" if (not is_dest_internal and bytes_sent > 1_000_000) else "info"

            self.add_edge(GraphEdge(
                source_id=src_host.node_id,
                target_id=dst_host.node_id,
                edge_type=EdgeType.CONNECTION,
                timestamp=ts,
                event_id=f"{eid}-host-host",
                source_log="network",
                status=str(row["status"]),
                severity=severity,
                attributes={"bytes_sent": bytes_sent, "service": str(row["service"]), "port": int(row["port"])},
            ))
            self.add_edge(GraphEdge(
                source_id=src_ip.node_id,
                target_id=dst_ip.node_id,
                edge_type=EdgeType.COMMUNICATION,
                timestamp=ts,
                event_id=f"{eid}-ip-ip",
                source_log="network",
                status=str(row["status"]),
                severity=severity,
                attributes={"bytes_sent": bytes_sent, "protocol": str(row.get("protocol", "TCP"))},
            ))
            self.add_edge(GraphEdge(
                source_id=dst_host.node_id,
                target_id=svc.node_id,
                edge_type=EdgeType.COMMUNICATION,
                timestamp=ts,
                event_id=f"{eid}-dst-svc",
                source_log="network",
                status=str(row["status"]),
                severity="info",
            ))

    def _ingest_endpoint_events(self, df: pd.DataFrame) -> None:
        for _, row in df.iterrows():
            host_name = str(row["host"])
            user = make_user_node(username=str(row["username"]))
            host = make_host_node(hostname=host_name)
            proc = make_process_node(
                host=host_name,
                process_name=str(row["process_name"]),
                pid=int(row["pid"]),
                command_line=str(row.get("command_line", "")),
            )
            parent_proc = make_process_node(
                host=host_name,
                process_name=str(row["parent_process"]),
                pid=int(row["parent_pid"]),
            )
            for node in (user, host, proc, parent_proc):
                self.add_node(node)

            ts = str(row["timestamp"])
            eid = str(row["event_id"])
            cmd = str(row.get("command_line", ""))
            is_suspicious_cmd = any(tok in cmd.lower() for tok in ("curl", "pg_dump", "tar ", "| bash", "powershell"))
            severity = "high" if is_suspicious_cmd else "info"

            # User -> Process execution
            self.add_edge(GraphEdge(
                source_id=user.node_id,
                target_id=proc.node_id,
                edge_type=EdgeType.EXECUTION,
                timestamp=ts,
                event_id=f"{eid}-user-proc",
                source_log="endpoint",
                severity=severity,
                attributes={"command_line": cmd},
            ))
            # Parent Process -> Child Process
            self.add_edge(GraphEdge(
                source_id=parent_proc.node_id,
                target_id=proc.node_id,
                edge_type=EdgeType.EXECUTION,
                timestamp=ts,
                event_id=f"{eid}-proc-tree",
                source_log="endpoint",
                severity=severity,
            ))
            # Host -> Process
            self.add_edge(GraphEdge(
                source_id=host.node_id,
                target_id=proc.node_id,
                edge_type=EdgeType.EXECUTION,
                timestamp=ts,
                event_id=f"{eid}-host-proc",
                source_log="endpoint",
                severity="info",
            ))

            file_path = str(row.get("file_path", "") or "").strip()
            if file_path and file_path.lower() != "nan":
                sensitivity = str(row.get("file_sensitivity", "normal"))
                fnode = make_file_node(host=host_name, file_path=file_path, sensitivity=sensitivity)
                self.add_node(fnode)
                self.add_edge(GraphEdge(
                    source_id=proc.node_id,
                    target_id=fnode.node_id,
                    edge_type=EdgeType.ACCESS,
                    timestamp=ts,
                    event_id=f"{eid}-proc-file",
                    source_log="endpoint",
                    severity="high" if sensitivity in ("high", "critical") else "info",
                    attributes={"sensitivity": sensitivity},
                ))

    def _ingest_security_events(self, df: pd.DataFrame) -> None:
        for _, row in df.iterrows():
            src = str(row["source_entity"])
            dst = str(row["target_entity"])
            if not self.graph.has_node(src):
                self.graph.add_node(src, node_id=src, node_type="Entity", label=src)
            if not self.graph.has_node(dst):
                self.graph.add_node(dst, node_id=dst, node_type="Entity", label=dst)

            self.add_edge(GraphEdge(
                source_id=src,
                target_id=dst,
                edge_type=EdgeType.ALERT,
                timestamp=str(row["timestamp"]),
                event_id=str(row["event_id"]),
                source_log="security",
                status="alert",
                severity=str(row.get("severity", "medium")),
                attributes={
                    "alert_type": str(row["alert_type"]),
                    "description": str(row.get("description", "")),
                },
            ))

    def get_subgraph_by_time_window(
        self,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
    ) -> nx.MultiDiGraph:
        """Return a temporal slice of the graph containing edges within [start_time, end_time]."""
        start_dt = datetime.fromisoformat(start_time) if start_time else None
        end_dt = datetime.fromisoformat(end_time) if end_time else None

        sliced = nx.MultiDiGraph()
        for u, v, k, data in self.graph.edges(keys=True, data=True):
            ts_str = data.get("timestamp")
            if not ts_str:
                continue
            ts_dt = datetime.fromisoformat(ts_str)
            if start_dt and ts_dt < start_dt:
                continue
            if end_dt and ts_dt > end_dt:
                continue
            if not sliced.has_node(u):
                sliced.add_node(u, **self.graph.nodes[u])
            if not sliced.has_node(v):
                sliced.add_node(v, **self.graph.nodes[v])
            sliced.add_edge(u, v, key=k, **data)

        return sliced

    def summary(self) -> Dict[str, object]:
        """Return high-level counts of nodes and edges grouped by type."""
        node_types: Dict[str, int] = {}
        for _, data in self.graph.nodes(data=True):
            ntype = str(data.get("node_type", "Unknown"))
            node_types[ntype] = node_types.get(ntype, 0) + 1

        edge_types: Dict[str, int] = {}
        for _, _, data in self.graph.edges(data=True):
            etype = str(data.get("edge_type", "Unknown"))
            edge_types[etype] = edge_types.get(etype, 0) + 1

        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "node_types": node_types,
            "edge_types": edge_types,
        }
