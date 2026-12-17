# Graph-Based Cyber Attack Detection

A cybersecurity analytics framework that models **users, IP addresses, devices, and security events** as a heterogeneous property graph to uncover suspicious relationships, lateral movement, and multi-hop attack paths.

Built with **Python**, **NetworkX**, and **Neo4j (Cypher)**, with an advanced extension using **Graph Neural Networks (GNN)**.

---

## 📌 Project Overview

Traditional SIEM rules and tabular anomaly detectors inspect logs largely in isolation, making it difficult to detect multi-stage intrusions such as credential stuffing followed by lateral movement and privilege escalation.

This project transforms flat security telemetry into a connected graph **G = (V, E)** so defenders can:
- Correlate entities across multiple hops in real time.
- Surface high-risk hubs and pivot hosts using structural centrality metrics.
- Query multi-hop attack paths from untrusted external IPs to high-criticality internal assets.
- Extend detection with Graph Neural Networks (GCN, GraphSAGE, GAT) for inductive node classification and link prediction.

---

## 🏗 System Architecture

1. **Data Ingestion & Normalization** — Parse structured authentication, firewall, and endpoint logs (CSV/JSON) with Python/Pandas.
2. **In-Memory Graph Engine (NetworkX)** — Construct a directed heterogeneous multigraph (`MultiDiGraph`) for rapid prototyping, centrality scoring, and subgraph extraction.
3. **Persistent Graph Database (Neo4j)** — Store the property graph persistently and execute declarative Cypher queries with index-free adjacency.
4. **Detection & Path Engine** — Run degree/betweenness/PageRank analytics, temporal burst detection, and shortest-path traversal.
5. **Advanced GNN Extension** — Export subgraphs and node features to PyTorch Geometric / DGL for deep learning on graph topology.

---

## 🕸 Heterogeneous Graph Data Model

### Node Labels
| Label | Unique Key | Key Attributes | Role |
| :--- | :--- | :--- | :--- |
| `User` | `user_id` | `username`, `role`, `department`, `privilege_level` | Human and service accounts |
| `IP` | `ip_address` | `is_external`, `subnet`, `geo_location`, `reputation_score` | Internal/external network addresses |
| `Device` | `device_id` | `hostname`, `os_type`, `device_role`, `criticality_tier` | Endpoints, jump hosts, servers |
| `Event` | `event_id` | `event_type`, `timestamp`, `status`, `severity` | Logins, alerts, file/process actions |

### Relationship Types
- `LOGGED_IN_FROM` (`User -> IP`)
- `ACCESSED` (`User -> Device`)
- `CONNECTED_TO` (`IP -> Device`)
- `TRIGGERED` (`User | Device -> Event`)
- `LATERAL_MOVE` (`Device -> Device`)

---

## 🛠 Technology Stack

- **Language:** Python 3.9+
- **Graph Analytics:** NetworkX
- **Graph Database:** Neo4j & Cypher
- **Data Processing:** Pandas, NumPy
- **Advanced ML Extension:** Graph Neural Networks (GCN, GraphSAGE, GAT via PyTorch Geometric / DGL)

---

## 🚀 Getting Started

### 1. Clone the Repository
```bash
git clone https://github.com/ajay-svce/graph-cyber-attack-detection.git
cd graph-cyber-attack-detection
```

### 2. Install Dependencies
```bash
pip install networkx pandas numpy neo4j matplotlib
# Optional for GNN extension:
# pip install torch torch-geometric
```

### 3. Neo4j Constraints & Indexes
Run the following Cypher statements in Neo4j Browser before importing logs:
```cypher
CREATE CONSTRAINT user_id_unique IF NOT EXISTS FOR (u:User) REQUIRE u.user_id IS UNIQUE;
CREATE CONSTRAINT ip_addr_unique IF NOT EXISTS FOR (i:IP) REQUIRE i.ip_address IS UNIQUE;
CREATE CONSTRAINT dev_id_unique IF NOT EXISTS FOR (d:Device) REQUIRE d.device_id IS UNIQUE;
CREATE INDEX event_time_idx IF NOT EXISTS FOR (e:Event) ON (e.timestamp);
```

---

## 🔍 Sample Cypher Queries

**Detect external IPs failing logins across more than 5 distinct users (Credential Stuffing):**
```cypher
MATCH (u:User)-[r:LOGGED_IN_FROM]->(i:IP {is_external: true})
WHERE r.status = 'FAILED'
WITH i, count(DISTINCT u) AS targeted_users
WHERE targeted_users > 5
RETURN i.ip_address, targeted_users
ORDER BY targeted_users DESC;
```

**Find the shortest attack path from an external IP to a high-criticality server:**
```cypher
MATCH (src:IP {is_external: true}), (dst:Device {criticality: 'HIGH'}),
      p = shortestPath((src)-[*..6]-(dst))
RETURN p;
```

---

## 🧠 Advanced Extension: Graph Neural Networks (GNN)

To go beyond static heuristics and centrality thresholds, the repository design supports GNN-based threat detection:
- **GCN (Graph Convolutional Network):** Semi-supervised classification of compromised hosts.
- **GraphSAGE:** Inductive neighbor sampling to score newly observed IPs and unseen devices.
- **GAT (Graph Attention Network):** Attention-weighted aggregation to highlight the specific edges driving an alert.

---

## 📄 Documentation & Deliverables

- **Presentation (10 Slides):** `graph_cyber_attack_slides.html`
- **Technical Project Report:** `graph_cyber_attack_report.html`

---

## 🗺 Roadmap

- [ ] Real-time streaming ingestion via Apache Kafka into Neo4j
- [ ] Temporal Graph Neural Networks (TGNN) for exact event ordering
- [ ] Automated SOAR playbook integration for incident containment
- [ ] Benchmark evaluation on LANL / DARPA OpTC / CIC-IDS2017 datasets

---

## 📝 License

This project is open source and available for educational and research purposes.