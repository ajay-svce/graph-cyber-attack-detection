# Graph-Based Cyber Attack Detection

A modular Python, NetworkX, and Neo4j mini-project that models enterprise security telemetry (authentication, network flows, endpoint processes, and IDS alerts) as a **temporal heterogeneous cyber-event graph** to uncover suspicious relationships, lateral movement, and multi-stage attack paths.

---

## Implemented Objectives (Objectives 1–6)

| # | Level | Objective | Implementation |
|---|---|---|---|
| **1** | Basic | Collect authentication, network, endpoint, and security-event data | `src/data_collector.py` |
| **2** | Basic | Define entities (`User`, `Host`, `IPAddress`, `Process`, `File`, `Service`) as graph nodes | `src/graph_schema.py` |
| **3** | Basic | Define relationships (`LOGIN`, `CONNECTION`, `EXECUTION`, `ACCESS`, `COMMUNICATION`, `ALERT`) as graph edges | `src/graph_schema.py` |
| **4** | Basic | Construct a temporal cyber-event graph from security logs | `src/temporal_graph.py` |
| **5** | Intermediate | Implement graph traversal techniques for identifying suspicious relationships | `src/graph_traversal.py` |
| **6** | Intermediate | Calculate graph features (degree, centrality, community membership, path length) | `src/graph_features.py` |

---

## Architecture

```text
  [Auth Logs] [Network Flows] [Endpoint Telemetry] [Security Alerts]
         \          |                  |                  /
          +---------+------------------+-----------------+
                                |
                                v
               1. SecurityDataCollector (src/data_collector.py)
                                |
                                v
               2. TemporalCyberGraph (src/temporal_graph.py)
                  - Nodes: User, Host, IPAddress, Process, File, Service
                  - Edges: LOGIN, CONNECTION, EXECUTION, ACCESS, COMMUNICATION, ALERT
                                |
          +---------------------+---------------------+
          |                     |                     |
          v                     v                     v
  3. Traversal Engine   4. Feature Extractor   5. Neo4j Exporter
  (graph_traversal.py)   (graph_features.py)   (neo4j_exporter.py)
  - Attack paths (DFS)   - Degree / Centrality - Cypher MERGE script
  - Lateral movement     - PageRank            - Live Bolt ingestion
  - Execution chains     - Communities (Modularity)
  - k-hop blast radius   - Shortest path lengths
```

---

## Project Structure

```text
graph-cyber-attack-detection/
├── main.py                      # End-to-end CLI pipeline
├── requirements.txt             # Python dependencies
├── LICENSE                      # MIT License
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── data_collector.py        # Objective 1: Multi-source log ingestion & synthetic attack generator
│   ├── graph_schema.py          # Objectives 2–3: Typed node & edge dataclasses
│   ├── temporal_graph.py        # Objective 4: NetworkX MultiDiGraph + time-window slicing
│   ├── graph_traversal.py       # Objective 5: Attack paths, lateral movement, execution chains
│   ├── graph_features.py        # Objective 6: Degree, centrality, communities, path lengths
│   ├── neo4j_exporter.py        # Neo4j Cypher script generator & Bolt driver loader
│   └── visualizer.py            # Matplotlib attack graph & centrality dashboard
├── tests/
│   └── test_pipeline.py         # Unit & integration tests
├── data/                        # Generated sample telemetry CSVs
└── outputs/
    ├── neo4j/                   # import_graph.cypher
    ├── reports/                 # node_features.csv, suspicious_paths.json, global_metrics.json
    └── visualizations/          # attack_graph.png, centrality_dashboard.png
```

---

## Quickstart

### 1. Clone & Install
```bash
git clone https://github.com/<your-username>/graph-cyber-attack-detection.git
cd graph-cyber-attack-detection
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Run the Pipeline
```bash
python main.py
```

This generates sample enterprise logs in `data/`, builds the temporal graph, runs traversal and structural feature extraction, exports Neo4j Cypher statements, and saves reports and PNG plots in `outputs/`.

### 3. Run Tests
```bash
pytest -v
# or using standard library:
python -m unittest discover -s tests -v
```

### 4. Load into Neo4j (Optional)
- **Offline import:** Open Neo4j Browser / AuraDB and run `outputs/neo4j/import_graph.cypher`.
- **Direct Python ingestion:**
  ```bash
  python main.py --neo4j-uri bolt://localhost:7687 --neo4j-user neo4j --neo4j-password <your-password>
  ```

---

## Simulated Attack Scenario

The built-in synthetic telemetry (`SecurityDataCollector.generate_synthetic_dataset`) includes normal baseline activity alongside a 5-stage intrusion:
1. **Brute-Force & Initial Access:** External IP `185.220.101.42` brute-forces SSH and compromises `jsmith` on `web-srv-01`.
2. **Malicious Execution:** `curl` downloads and pipes a remote stage-2 script to `bash`.
3. **Credential Access:** `cat` reads `/etc/app/db_creds.env` (`critical` sensitivity).
4. **Lateral Movement:** Attacker pivots `web-srv-01` → `db-srv-01` (SSH) → `fin-srv-01` (RDP).
5. **Exfiltration:** `fin-srv-01` transfers 58.4 MB to external C2 IP `91.214.124.77`.

---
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

## Advanced Extension Roadmap (Objectives 7–14)
- **Graph Anomaly Detection & Risk Scoring:** Combine node centrality, temporal burstiness, and rare edge types into composite entity risk scores.
- **Graph Neural Networks (GNN):** Export `outputs/reports/node_features.csv` and edge lists into **PyTorch Geometric** (`GCN` / `GraphSAGE` / `GAT`) for supervised or semi-supervised attack-path classification.
- **MITRE ATT&CK Mapping:** Map detected subgraphs (`BruteForce -> Execution -> Lateral Movement -> Exfiltration`) to ATT&CK tactics and techniques.
