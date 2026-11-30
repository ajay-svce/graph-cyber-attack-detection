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

## Advanced Extension Roadmap (Objectives 7–14)
- **Graph Anomaly Detection & Risk Scoring:** Combine node centrality, temporal burstiness, and rare edge types into composite entity risk scores.
- **Graph Neural Networks (GNN):** Export `outputs/reports/node_features.csv` and edge lists into **PyTorch Geometric** (`GCN` / `GraphSAGE` / `GAT`) for supervised or semi-supervised attack-path classification.
- **MITRE ATT&CK Mapping:** Map detected subgraphs (`BruteForce -> Execution -> Lateral Movement -> Exfiltration`) to ATT&CK tactics and techniques.
