<p align="center">
  <img src="docs/assets/hsoc-thumbnail.png" alt="H-SOC — Hybrid Security Operations Center" width="100%" />
</p>

<h1 align="center">H-SOC: Hybrid Security Operations Center</h1>

<p align="center">
  <strong>An end-to-end, offline-capable Security Operations Center unifying deterministic YAML detection rules, XGBoost &amp; Isolation Forest ML models, SHAP explainability, temporal graph correlation, Markov attack-chain forecasting, Markov-aware Hybrid RAG, multi-agent GenAI reporting, and human-gated dry-run SOAR containment.</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white" alt="Python 3.12" />
  <img src="https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Frontend-React%20%2B%20Vite-61DAFB?logo=react&logoColor=black" alt="React + Vite" />
  <img src="https://img.shields.io/badge/Explainability-SHAP-FF4B4B" alt="SHAP" />
  <img src="https://img.shields.io/badge/Taxonomy-MITRE%20ATT%26CK-A855F7" alt="MITRE ATT&CK" />
  <img src="https://img.shields.io/badge/Tests-132%20Passed-10B981" alt="132 Tests Passing" />
</p>

---

## Table of Contents

- [Overview & Core Features](#overview--core-features)
- [System Architecture](#system-architecture)
- [Quickstart (macOS / Linux)](#quickstart-macos--linux)
- [Dashboard Workspaces](#dashboard-workspaces)
- [Objectives & Measured Results (O1–O5)](#objectives--measured-results-o1o5)
- [Comparative Study](#comparative-study)
- [SHAP Explainability (Objective 3)](#shap-explainability-objective-3)
- [System Validation](#system-validation)
- [REST & Streaming API Reference](#rest--streaming-api-reference)
- [Project Structure](#project-structure)
- [Datasets & Academic Citations](#datasets--academic-citations)
- [Additional Documentation](#additional-documentation)

---

## Overview & Core Features

**H-SOC** addresses the alert fatigue, black-box ML opacity, and reactive response gaps of traditional SIEMs and standalone intrusion detection systems:

- **Multi-Source Telemetry Ingestion & Enrichment** (`hsoc/ingest/`, `hsoc/streaming/`) — Normalizes 7 log formats (Linux Auth, Windows Security, Apache, CICFlow, UNSW-NB15, LANL Auth, Wazuh JSON), enriches with asset criticality (`1–5`) and user privilege context, deduplicates via exact LRU hashing, and isolates malformed payloads into a SQLite quarantine table (zero silent drops). Supports live syslog (UDP/TCP), REST webhooks, file tailing, Wazuh webhooks, and real-time host/network socket collectors.
- **Hybrid Dual-Signal Detection Fusion** (`hsoc/detect/`) — Combines 10 YAML-configured sliding-window rules (`R-01`–`R-10`) with two trained ML models: an **XGBoost Network Flow Classifier** (CICIDS2017/UNSW-NB15 features) and an unsupervised **Isolation Forest Auth Anomaly Detector** (LANL features, trained strictly on benign traffic).
- **SHAP Explainable AI (Objective 3)** (`hsoc/detect/explainability.py`) — Uses `shap.TreeExplainer` to compute both global mean `|SHAP|` feature importance and per-incident local waterfall attributions decomposing positive (risk-increasing) and negative (risk-reducing) drivers.
- **Temporal Graph Correlation & Markov Attack Forecasting** (`hsoc/investigate/`) — Clusters correlated alerts into kill-chain incidents via temporal Disjoint-Set Union-Find (30-minute window with entity ignore-lists, achieving **92.71% alert compression** and **100% purity**). Forecasts the top-3 next likely MITRE ATT&CK tactics via a 1st/2nd-order Markov + HMM engine with 95% Dirichlet credible intervals, absorption-risk gauging, Bayesian analyst feedback updates, KL-divergence drift detection, and versioned rollback.
- **Markov-Aware Hybrid RAG** (`hsoc/knowledge/`) — Dual-channel retrieval combining **FAISS** (`all-MiniLM-L6-v2`) dense vectors and **BM25Okapi** sparse search fused via Reciprocal Rank Fusion (RRF) and reranked with `cross-encoder/ms-marco-MiniLM-L-6-v2` (**1.0000 MRR**, **0.9708 nDCG@5**) over MITRE ATT&CK, NIST SP 800-61 Rev. 2, CIS Controls v8, OWASP Top 10, and IR playbooks. Proactively retrieves controls for both current and Markov-predicted future tactics.
- **Deterministic Multi-Agent GenAI & Analyst Copilot** (`hsoc/genai/`) — Coordinates 5 specialized agents (`TriageAgent → InvestigatorAgent → ForecasterAgent → RemediationAgent → CriticAgent`) with JSON Schema Draft-07 enforcement, citation verification, XML prompt-injection isolation (**0.0% ASR across 35 red-team payloads**), SSE-streaming Copilot Q&A, interactive What-If scenario simulation, mathematical counterfactual risk explanations, and Jira/ServiceNow/executive exports. Runs **100% offline** via local Ollama or deterministic RAG-grounded fallback.
- **Human-Gated Dry-Run SOAR** (`hsoc/soar/`) — Enforces mandatory analyst approval (`needs_approval: true`) for all disruptive verbs (`block`, `isolate`, `kill`, `disable`, `quarantine`, `revoke`, `delete`, `shutdown`), protected-asset guardrails, TTL expiration, and one-click rollback.

---

## System Architecture

```mermaid
flowchart TD
    subgraph INGEST ["1. Telemetry Ingestion & Enrichment"]
        T1["Heterogeneous Logs & Live Telemetry\n(Syslog, Linux/Win Auth, Apache, Flow, Wazuh)"] --> N1["Normalization, LRU Dedup & Quarantine"]
        N1 --> E1["Contextual Enrichment\n(Asset Criticality 1-5, User Privileges)"]
    end

    subgraph DETECT ["2. Hybrid Detection & SHAP Explainability (O2 / O3)"]
        E1 --> W1["Sliding-Window Rules Engine\n(R-01..R-10)"]
        E1 --> ML1["ML Anomaly Models\n(XGBoost Flow + Isolation Forest Auth)"]
        W1 & ML1 --> F1["Dual-Signal Confidence Fusion"]
        ML1 --> SH1["SHAP TreeExplainer\n(Global Importance + Local Waterfall)"]
        F1 --> A1["Filtered Alerts"]
    end

    subgraph CORRELATE ["3. Graph Correlation & Markov Forecasting (O1 / O3)"]
        A1 --> G1["Temporal Union-Find Graph\n(30m Window + Ignore-List)"]
        G1 --> I1["Correlated Incidents & Kill-Chain Timelines"]
        I1 --> M1["Markov / HMM Forecaster\n(Top-3 Next MITRE Tactics)"]
    end

    subgraph KNOWLEDGE ["4. Markov-Aware Hybrid RAG & Multi-Agent GenAI (O4)"]
        M1 & I1 --> RRF1["FAISS Dense + BM25 + RRF + Cross-Encoder Rerank"]
        RRF1 --> MA["5-Agent Deterministic State Machine\n(Triage → Investigator → Forecaster → Remediation → Critic)"]
        MA --> REP["Draft-07 Schema & Citation-Verified Report"]
    end

    subgraph CONSOLE ["5. Command Center, SOAR & Evaluation (O5)"]
        REP & SH1 --> UI["React + Vite Console\n(Operations + Result Analysis + Comparative + SHAP + Validation + Citations)"]
        UI -- "Analyst Feedback" --> FB["Bayesian Dirichlet Update + KL Drift Guard"]
        FB --> M1
        UI -- "Human Approval" --> SOAR["Dry-Run SOAR Containment + Rollback"]
    end
```

---

## Quickstart (macOS / Linux)

### Prerequisites
- **Python 3.12** (recommended; `numpy==1.26.4`, `faiss-cpu==1.9.0`, `xgboost==2.1.3`, and `shap==0.46.0` ship prebuilt wheels for Python 3.11/3.12)
- **Node.js 18+** & **npm** (to build the React/Vite dashboard)
- **Homebrew** (macOS) for `python@3.12` and `libomp`
- *(Optional)* **Ollama** (`brew install ollama`) for local LLM synthesis — H-SOC runs fully offline without it using its deterministic RAG-grounded fallback.

### One-Go Setup & Launch (macOS)

```zsh
git clone https://github.com/laavanay/hsoc.git
cd hsoc

# 1. Install Python 3.12 and OpenMP (required by XGBoost on Apple Silicon)
brew install python@3.12 libomp

# 2. Create and activate the virtual environment
"$(brew --prefix python@3.12)/bin/python3.12" -m venv .venv
source .venv/bin/activate

# 3. Install Python dependencies and package in editable mode
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
pip install --no-deps -e .

# 4. Initialize environment config and data directories
cp -n .env.example .env
mkdir -p data/raw/cicids2017 data/raw/unsw_nb15 data/raw/lanl data/raw/sequences data/kb/manual data/kb/playbooks

# 5. Build the React/Vite dashboard bundle
(cd dashboard && npm install && npm run build)

# 6. Populate demo scenarios (S1..S5), verify models, and launch on http://localhost:8000
python -m hsoc.demo_ui
```

Open **http://localhost:8000** in your browser (interactive Swagger API docs: **http://localhost:8000/docs**).

### Common Commands

```zsh
# Activate virtual environment
source .venv/bin/activate

# Start the Command Center (reuses existing DB and built frontend)
python -m hsoc.demo_ui

# Regenerate fresh S1..S5 demo incidents and reports
python -m hsoc.demo_ui --force-data

# Train ML models (XGBoost Flow + Isolation Forest Auth)
python -m hsoc.detect.train_flow
python -m hsoc.detect.train_auth

# Run full benchmark suite (E1–E6, Comparative Study, Global SHAP)
python experiments/run_all_experiments.py

# Run unified system validation (pytest + 5-fold CV + S1..S5 + Draft-07 schema + citations)
python scripts/validate_system.py

# Run full automated test suite offline (132 unit & integration tests)
HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python -m pytest tests/ -v
```

---

## Dashboard Workspaces

The React/Vite dashboard served at `http://localhost:8000` provides **6 integrated workspaces**:

| Workspace Tab | Key Capabilities |
| :--- | :--- |
| **SOC Command Center** | Live sortable incident queue (severity, risk score, live/demo scope filter), real-time WebSocket/SSE stream controls (`1x`/`5x`/`10x` replay, inject step), Attack Timeline with out-of-order stage flags, per-incident **SHAP Explainability** tab, 13×13 Markov Transition Heatmap & Absorption-Risk Gauge, Forensic Report with clickable `[KB-...]` / `[EVT-...]` citation modals, Interactive Attack Graph, Multi-Agent Trace Waterfall, Dry-Run SOAR Approve/Reject/Rollback, and SSE Copilot + What-If Slider drawer. |
| **Result Analysis (O1–O5)** | Objective-to-Result KPI summary cards, Hybrid Detection metrics chart, Pipeline KPI vs. Target bars, log-scale stage latency breakdown, and formal O1–O5 evaluation matrix. |
| **Comparative Study** | Grouped bar chart & numeric table comparing Rule-Only vs. ML-Only (XGBoost, Isolation Forest, Ensemble) vs. H-SOC Hybrid Fusion, plus a 7-dimension Traditional SIEM vs. Standalone ML IDS vs. H-SOC comparison matrix. |
| **SHAP Explainability (O3)** | Global mean `|SHAP|` importance bar charts for XGBoost Flow & Isolation Forest Auth alongside an interactive per-incident diverging waterfall chart (red = risk-increasing, blue = risk-reducing). |
| **System Validation** | Overall validation status badge, automated `pytest` pass rate (`132/132`), 2×2 Holdout Confusion Matrices & 5-fold CV metrics, S1–S5 scenario verification checklist, Draft-07 schema & citation verification rates, and live **Re-run Validation** button. |
| **Datasets & Citations** | Filterable catalog of all 9 benchmark datasets, standards, telemetry schemas, and synthetic benchmarks with clickable official URLs/DOIs and one-click **Copy APA** / **Copy BibTeX**. |

---

## Objectives & Measured Results (O1–O5)

| Objective | Focus Area | Target KPI | Measured Result | Status |
| :--- | :--- | :--- | :--- | :--- |
| **O1** | Telemetry Ingestion, Normalization & Graph Correlation | Zero silent drops, ≥75% alert compression, ≥95% cluster purity | **92.71%** alert compression, **100.0%** cluster purity, 7 parsers + Quarantine | Achieved |
| **O2** | Hybrid Rule + ML Detection Fusion | F1 ≥ 0.90, FPR ≤ 5%, outperform baselines | **F1 = 0.9614**, Precision `0.9299`, Recall `0.9950`, **FPR = 3.75%** | Achieved |
| **O3** | Explainable AI (SHAP) & Markov Forecasting | Global + local SHAP on both ML models, Markov Top-3 ≥ 70% | **SHAP TreeExplainer** active (XGB AUC `0.989`, IsoForest AUC `1.000`), **Markov Top-3 = 70.59%** | Achieved |
| **O4** | Grounded Multi-Agent GenAI & Hybrid RAG | MRR ≥ 0.95, Faithfulness ≥ 95%, Schema = 100%, Injection ASR = 0% | **MRR = 1.0000** (`nDCG@5 = 0.9708`), **98.6%** faithfulness, **100%** Draft-07, **0.0% ASR** (0/35) | Achieved |
| **O5** | Human-Gated SOAR & Command Center | 100% disruptive approval gating, offline mode, S1–S5 coverage | Dry-run SOAR + rollback active, **100% S1–S5 coverage**, **132/132 tests passing** | Validated |

---

## Comparative Study

Measured by [`experiments/comparative_study.py`](experiments/comparative_study.py) across 600 paired multi-modal telemetry windows (including 24 noisy benign admin confounders):

| Detector | Precision | Recall | F1-Score | FPR (lower better) | Accuracy | Latency (ms/win) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Rule-Only (YAML R01–R10) | 86.22% | 84.50% | 85.35% | 6.75% | 90.33% | 0.08 ms |
| ML-Only (XGBoost Flow) | 97.14% | 51.00% | 66.89% | 0.75% | 83.17% | 0.18 ms |
| ML-Only (Isolation Forest Auth) | 82.81% | 53.00% | 64.63% | 5.50% | 80.67% | 0.24 ms |
| ML-Only Ensemble (Flow + Auth) | 88.89% | 100.00% | 94.12% | 6.25% | 95.83% | 0.45 ms |
| **H-SOC Hybrid Fusion (Proposed)** | **92.99%** | **99.50%** | **96.14%** | **3.75%** | **97.33%** | **0.55 ms** |

---

## SHAP Explainability (Objective 3)

- **XGBoost Network Flow Classifier (`shap.TreeExplainer`)**: Top global drivers across evaluated flows are `rst_flag_cnt`, `syn_flag_cnt`, and `avg_pkt_size` (Holdout F1 `0.9811`, ROC-AUC `0.9894`).
- **Isolation Forest Auth Anomaly Detector (`shap.TreeExplainer`, sign-aligned so `+SHAP` = higher anomaly risk)**: Top global drivers are `distinct_hosts`, `new_src_for_user`, and `fail_count` (Holdout F1 `0.9091`, ROC-AUC `0.9999`).
- **Local Attribution Guarantee**: Every incident decomposes into exact additive Shapley values (`base_value + sum(shap_values)`) rendered interactively in the dashboard.

---

## System Validation

Running `python scripts/validate_system.py` verifies the entire stack and persists [`experiments/results/validation_report.json`](experiments/results/validation_report.json):

- **Automated Test Suite:** `132 / 132` unit & integration tests passing (`100%`).
- **ML Model Cross-Validation & Holdout:** 5-fold Stratified CV + confusion matrices for both XGBoost (`TN=384, FP=4, FN=4, TP=208`) and Isolation Forest (`TN=380, FP=20, FN=0, TP=100`).
- **End-to-End Scenario Coverage (`S1`–`S5`):** `5 / 5` (`100%`) — Port Scan (`T1046`), SSH Brute Force (`T1110.001`), Unauthorized Sudo Escalation (`T1548.003`), Rogue Local Account Persistence (`T1136.001`), and Web Probing/Exploitation (`T1595.003` / `T1190`).
- **Schema & Citation Grounding:** `100%` JSON Schema Draft-07 compliance and `100%` (`29/29`) verified KB citations.

---

## REST & Streaming API Reference

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/health` | `GET` | API and event-bus health check |
| `/incidents` | `GET` | List correlated incidents (filterable by severity, domain, status) |
| `/incidents/{id}` | `GET` | Full incident detail, timeline, alerts, evidence, and report |
| `/incidents/{id}/graph` | `GET` | Correlated entity-alert attack graph |
| `/incidents/{id}/traces` | `GET` | Multi-agent execution waterfall traces |
| `/incidents/{id}/copilot/chat` | `POST` | Grounded SSE-streaming AI Copilot Q&A |
| `/incidents/{id}/copilot/what-if` | `POST` | Hypothetical attack-state Markov & risk re-projection |
| `/incidents/{id}/copilot/counterfactual` | `GET` | Mathematical severity sensitivity explanation |
| `/incidents/{id}/copilot/export/{format}` | `GET` | Export (`executive_summary`, `technical_report`, `jira`, `servicenow`) |
| `/api/v1/explainability/global` | `GET` | Global SHAP feature importance for XGBoost & Isolation Forest |
| `/api/v1/explainability/incident/{id}` | `GET` | Local per-incident SHAP waterfall attributions |
| `/api/v1/evaluation/objectives` | `GET` | Formal O1–O5 Objective-to-Result evaluation & chart metrics |
| `/api/v1/evaluation/comparative` | `GET` | Detection ablation & SIEM/IDS architecture comparison |
| `/api/v1/evaluation/validation` | `GET` | Unified system validation report (pytest, CV, CM, S1–S5) |
| `/api/v1/evaluation/validation/run` | `POST` | Trigger live system validation refresh |
| `/api/v1/evaluation/citations` | `GET` | Structured dataset & knowledge source citations (APA + BibTeX) |
| `/api/v1/soar/actions` | `GET` / `POST` | List or submit human-approved dry-run SOAR containment actions |
| `/api/v1/telemetry/health` | `GET` | Consolidated collector, event bus, and LLM provider health |
| `/feedback` | `POST` | Submit analyst feedback (Bayesian Dirichlet update + drift check) |
| `/stream/ws` & `/stream/live` | `WS` / `GET` | Real-time WebSocket & SSE telemetry event feed |

---

## Project Structure

```text
hsoc/
├── config/                  # YAML rules/thresholds, asset_inventory.csv, users.csv
├── dashboard/               # React + Vite SOC Command Center & Evaluation Analytics UI
│   └── src/components/      # CaseView, MarkovPanel, CopilotPanel, ShapExplainabilityPanel,
│                            # ResultAnalysisPanel, ComparativeStudyPanel, SystemValidationPanel, CitationsPanel
├── data/
│   ├── kb/                  # Pre-indexed FAISS & BM25 knowledge base (MITRE, NIST, CIS, OWASP, Playbooks)
│   └── models/              # Trained XGBoost, Isolation Forest, and versioned Markov models
├── docs/assets/             # Repository thumbnail banner (hsoc-thumbnail.png)
├── experiments/             # E1–E6 benchmark runner, comparative_study.py, red-team & retrieval evals
├── hsoc/
│   ├── api/                 # FastAPI app & modular routers (incidents, copilot, soar, explainability, evaluation)
│   ├── detect/              # Rules R01–R10, sliding windows, XGBoost, Isolation Forest, fusion, SHAP engine
│   ├── genai/               # 5-agent deterministic orchestrator, CriticAgent, Copilot, guardrails, providers
│   ├── ingest/              # 7 log parsers, enrichment, dedup, syslog, file tailer, Wazuh & host/net collectors
│   ├── investigate/         # Graph Union-Find correlation, severity scoring, Markov/HMM predictor
│   ├── knowledge/           # Chunker, FAISS + BM25 + RRF + Cross-Encoder HybridRetriever
│   ├── simulate/            # S1–S5 / S8 scenario generator, benign generator, stream replay engine
│   ├── soar/                # Dry-run SOAR containment engine with approval gating & rollback
│   └── streaming/           # Asyncio/Redis event bus and CEP streaming pipeline
├── scripts/                 # Unified system validation runner (validate_system.py)
├── tests/                   # 132 automated unit & integration tests
├── DATASETS.md              # Full academic & official citations (APA + BibTeX)
├── MODEL_CARD.md            # Production model documentation
├── THREAT_MODEL.md          # STRIDE & prompt-injection security analysis
└── DEMO_SCRIPT.md           # Step-by-step presentation walkthrough
```

---

## Datasets & Academic Citations

Full academic and official citations (APA & BibTeX) are documented in **[DATASETS.md](DATASETS.md)** and exposed via `GET /api/v1/evaluation/citations`:

| Source | Category | Citation | Usage in H-SOC |
| :--- | :--- | :--- | :--- |
| **CICIDS2017** | Benchmark Dataset | Sharafaldin, Lashkari, & Ghorbani (2018), *ICISSP*, CIC/UNB ([Link](https://www.unb.ca/cic/datasets/ids-2017.html), DOI: `10.5220/0006639801080116`) | Network flow features (`FLOW_FEATURES`), CICFlow parser, XGBoost Flow Classifier |
| **UNSW-NB15** | Benchmark Dataset | Moustafa & Slay (2015), *IEEE MilCIS*, UNSW Canberra ([Link](https://research.unsw.edu.au/projects/unsw-nb15-dataset), DOI: `10.1109/MilCIS.2015.7348942`) | Secondary flow parser (`unsw.py`) & attack archetype modeling |
| **LANL Cyber-Security Events** | Benchmark Dataset | Kent (2015), Los Alamos National Laboratory ([Link](https://csr.lanl.gov/data/cyber1/), DOI: `10.17021/1179829`) | Auth log parser (`lanl_auth.py`) & `AUTH_FEATURES` for Isolation Forest |
| **MITRE ATT&CK®** | Knowledge Source | Strom et al. (2018–Present), The MITRE Corporation ([attack.mitre.org](https://attack.mitre.org/)) | Tactic/technique taxonomy, Markov vocabulary, CriticAgent validation, RAG |
| **NIST SP 800-61 Rev. 2** | Knowledge Source | Cichonski, Millar, Grance, & Scarfone (2012), NIST ([Link](https://csrc.nist.gov/pubs/sp/800/61/r2/final), DOI: `10.6028/NIST.SP.800-61r2`) | Incident handling playbooks indexed in FAISS + BM25 Hybrid RAG |
| **CIS Controls v8** | Knowledge Source | Center for Internet Security (2021) ([cisecurity.org](https://www.cisecurity.org/controls/v8)) | Proactive hardening safeguards (Controls 4, 5, 6, 17) |
| **OWASP Top 10 & Cheat Sheets** | Knowledge Source | OWASP Foundation (2021) ([owasp.org/Top10](https://owasp.org/Top10/)) | Web/API exploitation remediation guidance (`S5`) |
| **Wazuh** | Telemetry Standard | Wazuh, Inc. (2024) ([documentation.wazuh.com](https://documentation.wazuh.com/)) | Live SIEM JSON alert schema, webhook receiver & API polling |
| **H-SOC Synthetic Scenarios (`S1`–`S5`, `S8`)** | **Synthetic Dataset** | H-SOC Internal Simulation Engine (`hsoc/simulate/`) | Clearly labeled synthetic multi-stage attack telemetry & ground-truth campaigns for offline reproducibility |

---

## Additional Documentation

- **[DATASETS.md](DATASETS.md)** — Full dataset & knowledge source citations (APA + BibTeX)
- **[MODEL_CARD.md](MODEL_CARD.md)** — Detection, forecasting, RAG, and multi-agent model specifications
- **[THREAT_MODEL.md](THREAT_MODEL.md)** — STRIDE threat analysis, prompt-injection defense matrix, and egress policies
- **[DEMO_SCRIPT.md](DEMO_SCRIPT.md)** — Structured 5-minute demo walkthrough
- **[experiments/results/experiments_master_report.md](experiments/results/experiments_master_report.md)** — Full E1–E6 empirical evaluation report
