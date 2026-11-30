"""
Objective 2 & 3: Graph Entity (Node) and Relationship (Edge) Schema Definitions.

Defines canonical node types (User, Host, IPAddress, Process, File, Service)
and directed relationship types (LOGIN, CONNECTION, EXECUTION, ACCESS,
COMMUNICATION, ALERT) for constructing a temporal cyber-event graph.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict


class NodeType(str, Enum):
    USER = "User"
    HOST = "Host"
    IP = "IPAddress"
    PROCESS = "Process"
    FILE = "File"
    SERVICE = "Service"


class EdgeType(str, Enum):
    LOGIN = "LOGIN"
    CONNECTION = "CONNECTION"
    EXECUTION = "EXECUTION"
    ACCESS = "ACCESS"
    COMMUNICATION = "COMMUNICATION"
    ALERT = "ALERT"


@dataclass
class GraphNode:
    """Represents an entity node in the cyber-event graph."""

    node_id: str
    node_type: NodeType
    label: str
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "node_id": self.node_id,
            "node_type": self.node_type.value,
            "label": self.label,
        }
        data.update(self.attributes)
        return data


@dataclass
class GraphEdge:
    """Represents a directed temporal relationship between two entities."""

    source_id: str
    target_id: str
    edge_type: EdgeType
    timestamp: str
    event_id: str
    source_log: str
    status: str = "success"
    severity: str = "info"
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data = {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "timestamp": self.timestamp,
            "event_id": self.event_id,
            "source_log": self.source_log,
            "status": self.status,
            "severity": self.severity,
        }
        data.update(self.attributes)
        return data


def make_user_node(username: str, role: str = "employee", department: str = "general", privilege: str = "standard") -> GraphNode:
    return GraphNode(
        node_id=f"user:{username}",
        node_type=NodeType.USER,
        label=username,
        attributes={"role": role, "department": department, "privilege": privilege},
    )


def make_host_node(hostname: str, os_name: str = "Linux", criticality: str = "medium", subnet: str = "10.0.1.0/24") -> GraphNode:
    return GraphNode(
        node_id=f"host:{hostname}",
        node_type=NodeType.HOST,
        label=hostname,
        attributes={"os": os_name, "criticality": criticality, "subnet": subnet},
    )


def make_ip_node(ip: str, is_internal: bool = True, reputation: str = "benign") -> GraphNode:
    return GraphNode(
        node_id=f"ip:{ip}",
        node_type=NodeType.IP,
        label=ip,
        attributes={"is_internal": is_internal, "reputation": reputation},
    )


def make_process_node(host: str, process_name: str, pid: int, command_line: str = "") -> GraphNode:
    return GraphNode(
        node_id=f"proc:{host}:{process_name}:{pid}",
        node_type=NodeType.PROCESS,
        label=f"{process_name} ({pid})",
        attributes={"host": host, "process_name": process_name, "pid": pid, "command_line": command_line},
    )


def make_file_node(host: str, file_path: str, sensitivity: str = "normal") -> GraphNode:
    return GraphNode(
        node_id=f"file:{host}:{file_path}",
        node_type=NodeType.FILE,
        label=file_path,
        attributes={"host": host, "path": file_path, "sensitivity": sensitivity},
    )


def make_service_node(service_name: str, port: int, protocol: str = "TCP") -> GraphNode:
    return GraphNode(
        node_id=f"svc:{service_name}:{port}",
        node_type=NodeType.SERVICE,
        label=f"{service_name}:{port}",
        attributes={"service_name": service_name, "port": port, "protocol": protocol},
    )
