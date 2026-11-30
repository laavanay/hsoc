# Datasets, Knowledge Sources & Academic Citations

This document provides complete academic and official citations for **every** dataset, threat taxonomy, security standard, telemetry schema, and synthetic evaluation benchmark used in the **H-SOC (Hybrid Security Operations Center)** platform.

All citations are also served programmatically via `GET /api/v1/evaluation/citations` and rendered with one-click APA / BibTeX copy inside the H-SOC Command Center Dashboard (**Analytics & Evaluation → Datasets & Citations**).

---

## Summary Matrix

| Source | Category | Authors / Organization | Year | Official URL / DOI | Usage in H-SOC |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **CICIDS2017** | Benchmark Dataset | Sharafaldin, Lashkari, & Ghorbani (CIC / UNB) | 2018 | [UNB CIC](https://www.unb.ca/cic/datasets/ids-2017.html) · DOI: `10.5220/0006639801080116` | Network flow feature blueprint (`FLOW_FEATURES`), CICFlow parser (`hsoc/ingest/parsers/cicflow.py`), XGBoost Flow Classifier (`hsoc/detect/train_flow.py`) |
| **UNSW-NB15** | Benchmark Dataset | Moustafa & Slay (UNSW Canberra) | 2015 | [UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset) · DOI: `10.1109/MilCIS.2015.7348942` | Secondary network flow parser (`hsoc/ingest/parsers/unsw.py`) & attack taxonomy modeling (Reconnaissance, Exploits, Fuzzers, DoS) |
| **LANL Cyber-Security Events** | Benchmark Dataset | Kent (Los Alamos National Laboratory) | 2015 | [LANL CSR](https://csr.lanl.gov/data/cyber1/) · DOI: `10.17021/1179829` | Authentication log parser (`hsoc/ingest/parsers/lanl_auth.py`) & behavioral feature design (`AUTH_FEATURES`) for Isolation Forest Auth Anomaly Detector |
| **MITRE ATT&CK® Enterprise** | Knowledge Source | Strom et al. (The MITRE Corporation) | 2018–Present | [attack.mitre.org](https://attack.mitre.org/) | Tactic/technique taxonomy, Markov transition vocabulary, CriticAgent ID verification, and Hybrid RAG chunks |
| **NIST SP 800-61 Rev. 2** | Knowledge Source | Cichonski, Millar, Grance, & Scarfone (NIST) | 2012 | [NIST CSRC](https://csrc.nist.gov/pubs/sp/800/61/r2/final) · DOI: `10.6028/NIST.SP.800-61r2` | Incident response lifecycle playbooks indexed into FAISS + BM25 Hybrid RAG |
| **CIS Critical Security Controls v8** | Knowledge Source | Center for Internet Security (CIS) | 2021 | [cisecurity.org](https://www.cisecurity.org/controls/v8) | Hardening controls (Controls 4, 5, 6, 17) retrieved for proactive Markov-predicted tactics |
| **OWASP Top 10 (2021) & Cheat Sheet Series** | Knowledge Source | OWASP Foundation | 2021 | [owasp.org/Top10](https://owasp.org/Top10/) | Web/API security controls & remediation steps for S5 web probing/exploitation alerts |
| **Wazuh SIEM Schema** | Telemetry Standard | Wazuh, Inc. | 2024 | [documentation.wazuh.com](https://documentation.wazuh.com/) | JSON alert parser (`hsoc/ingest/parsers/wazuh_json.py`), webhook receiver, and Manager REST API client |
| **H-SOC Synthetic Scenarios (S1–S5, S8)** | **Synthetic Dataset** | H-SOC Project (Internal Generator) | 2026 | Local (`hsoc/simulate/`) | Clearly labeled synthetic multi-stage attack telemetry & ground-truth red-team campaigns for offline reproducibility |

---

## Detailed Academic & Official Citations

### 1. CICIDS2017 Intrusion Detection Evaluation Dataset
- **Authors:** Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani
- **Organization / Venue:** Canadian Institute for Cybersecurity (University of New Brunswick); *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP 2018)*, pp. 108–116
- **URL:** https://www.unb.ca/cic/datasets/ids-2017.html
- **DOI:** https://doi.org/10.5220/0006639801080116
- **Role in H-SOC:** Defines the CICFlowMeter feature schema (`flow_duration_ms`, `tot_fwd_pkts`, `tot_bwd_pkts`, `flow_bytes_per_sec`, `flow_pkts_per_sec`, `syn_flag_cnt`, `rst_flag_cnt`, `avg_pkt_size`) used by `hsoc/ingest/parsers/cicflow.py`, `hsoc/detect/train_flow.py` (XGBoost), and SHAP feature attributions.
- **APA:** Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward generating a new intrusion detection dataset and intrusion traffic characterization. In *Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP 2018)* (pp. 108–116). SciTePress. https://doi.org/10.5220/0006639801080116

```bibtex
@inproceedings{sharafaldin2018cicids2017,
  author    = {Sharafaldin, Iman and Lashkari, Arash Habibi and Ghorbani, Ali A.},
  title     = {Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization},
  booktitle = {Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP)},
  year      = {2018},
  pages     = {108--116},
  doi       = {10.5220/0006639801080116}
}
```

### 2. UNSW-NB15 Network Intrusion Dataset
- **Authors:** Nour Moustafa and Jill Slay
- **Organization / Venue:** University of New South Wales (UNSW Canberra); *2015 Military Communications and Information Systems Conference (MilCIS)*, IEEE, pp. 1–6
- **URL:** https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **DOI:** https://doi.org/10.1109/MilCIS.2015.7348942
- **Role in H-SOC:** Parsed by `hsoc/ingest/parsers/unsw.py` and used to inform modern network attack distributions (Reconnaissance, Fuzzers, Exploits, DoS) for cross-dataset robustness.
- **APA:** Moustafa, N., & Slay, J. (2015). UNSW-NB15: A comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set). In *2015 Military Communications and Information Systems Conference (MilCIS)* (pp. 1–6). IEEE. https://doi.org/10.1109/MilCIS.2015.7348942

```bibtex
@inproceedings{moustafa2015unswnb15,
  author    = {Moustafa, Nour and Slay, Jill},
  title     = {UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems},
  booktitle = {2015 Military Communications and Information Systems Conference (MilCIS)},
  year      = {2015},
  pages     = {1--6},
  publisher = {IEEE},
  doi       = {10.1109/MilCIS.2015.7348942}
}
```

### 3. LANL Comprehensive, Multi-Source Cyber-Security Events
- **Author:** Alexander D. Kent
- **Organization / Venue:** Los Alamos National Laboratory (LANL), 2015
- **URL:** https://csr.lanl.gov/data/cyber1/
- **DOI:** https://doi.org/10.17021/1179829
- **Role in H-SOC:** Guides enterprise authentication telemetry parsing (`hsoc/ingest/parsers/lanl_auth.py`) and per-entity behavioral anomaly features (`fail_count`, `fail_ratio`, `distinct_users`, `distinct_hosts`, `hour_of_day`, `privileged`, `new_src_for_user`) for the Isolation Forest Auth Anomaly Detector (`hsoc/detect/train_auth.py`).
- **APA:** Kent, A. D. (2015). *Comprehensive, multi-source cyber-security events* [Data set]. Los Alamos National Laboratory. https://doi.org/10.17021/1179829

```bibtex
@misc{kent2015lanl,
  author       = {Kent, Alexander D.},
  title        = {Comprehensive, Multi-Source Cyber-Security Events},
  year         = {2015},
  howpublished = {Los Alamos National Laboratory},
  doi          = {10.17021/1179829},
  url          = {https://csr.lanl.gov/data/cyber1/}
}
```

### 4. MITRE ATT&CK® Enterprise Framework
- **Authors:** Blake E. Strom, Andy Applebaum, Doug P. Miller, Kathryn C. Nickels, Adam G. Pennington, and Cody B. Thomas
- **Organization:** The MITRE Corporation
- **URL:** https://attack.mitre.org/
- **Role in H-SOC:** Provides canonical STIX 2.1 Enterprise tactics and techniques (`T1046`, `T1110.001`, `T1078`, `T1548.003`, `T1136.001`, `T1595.003`, `T1190`), the Markov transition model vocabulary, CriticAgent hallucination validation, and RAG knowledge chunks.
- **APA:** Strom, B. E., Applebaum, A., Miller, D. P., Nickels, K. C., Pennington, A. G., & Thomas, C. B. (2018). *MITRE ATT&CK: Design and philosophy*. The MITRE Corporation. https://attack.mitre.org/

```bibtex
@techreport{strom2018mitre,
  author      = {Strom, Blake E. and Applebaum, Andy and Miller, Doug P. and Nickels, Kathryn C. and Pennington, Adam G. and Thomas, Cody B.},
  title       = {MITRE ATT\&CK: Design and Philosophy},
  institution = {The MITRE Corporation},
  year        = {2018},
  url         = {https://attack.mitre.org/}
}
```

### 5. NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide
- **Authors:** Paul Cichonski, Tom Millar, Tim Grance, and Karen Scarfone
- **Organization:** National Institute of Standards and Technology (NIST), 2012
- **URL:** https://csrc.nist.gov/pubs/sp/800/61/r2/final
- **DOI:** https://doi.org/10.6028/NIST.SP.800-61r2
- **Role in H-SOC:** Indexed into the Hybrid RAG knowledge base (`data/kb/`) to ground containment, eradication, and recovery recommendations in `RemediationAgent` and Analyst Copilot responses.
- **APA:** Cichonski, P., Millar, T., Grance, T., & Scarfone, K. (2012). *Computer security incident handling guide* (NIST Special Publication 800-61 Rev. 2). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-61r2

```bibtex
@techreport{cichonski2012nist,
  author      = {Cichonski, Paul and Millar, Tom and Grance, Tim and Scarfone, Karen},
  title       = {Computer Security Incident Handling Guide},
  institution = {National Institute of Standards and Technology},
  number      = {NIST SP 800-61 Rev. 2},
  year        = {2012},
  doi         = {10.6028/NIST.SP.800-61r2}
}
```

### 6. CIS Critical Security Controls Version 8
- **Organization:** Center for Internet Security (CIS), 2021
- **URL:** https://www.cisecurity.org/controls/v8
- **Role in H-SOC:** Controls 4, 5, 6, and 17 (Enterprise Configuration, Account Management, Access Control, Incident Response) are indexed in `data/kb/` for proactive defense recommendations aligned with predicted next tactics.
- **APA:** Center for Internet Security. (2021). *CIS Critical Security Controls Version 8*. Center for Internet Security. https://www.cisecurity.org/controls/v8

### 7. OWASP Top 10 (2021) & Cheat Sheet Series
- **Organization:** Open Worldwide Application Security Project (OWASP Foundation), 2021
- **URL:** https://owasp.org/Top10/ · https://cheatsheetseries.owasp.org/
- **Role in H-SOC:** Indexed into the RAG knowledge base for web exploitation & admin-path fuzzing remediation (`S5` / `T1595.003` / `T1190`).
- **APA:** OWASP Foundation. (2021). *OWASP Top 10:2021 — The ten most critical web application security risks & Cheat Sheet Series*. OWASP Foundation. https://owasp.org/Top10/

### 8. Wazuh Open Source Security Platform
- **Organization:** Wazuh, Inc.
- **URL:** https://documentation.wazuh.com/
- **Role in H-SOC:** Defines the real-time JSON alert schema ingested via `hsoc/ingest/parsers/wazuh_json.py`, active Manager API polling (`hsoc/ingest/wazuh_client.py`), and webhook ingestion (`POST /api/v1/telemetry/wazuh/webhook`).
- **APA:** Wazuh, Inc. (2024). *Wazuh open source security platform documentation: Alert schema and Manager API*. Wazuh, Inc. https://documentation.wazuh.com/

### 9. H-SOC Internal Synthetic Datasets (Explicitly Labeled as Synthetic)
- **Source:** Generated deterministically inside H-SOC (`hsoc/simulate/scenario_generator.py`, `hsoc/simulate/benign_generator.py`, `hsoc/simulate/llm_scenarios.py`, `hsoc/detect/train_flow.py`, `hsoc/detect/train_auth.py`).
- **Purpose:** Enables 100% reproducible offline execution, unit/integration testing, comparative ablation studies, and attack replay (`S1` Port Scan, `S2` SSH Brute Force, `S3` Unauthorized Sudo Escalation, `S4` Rogue Account Persistence, `S5` Web Exploit, `S8` Live Stream Scenario, and 60 Markov multi-stage campaigns) without requiring external downloads of multi-gigabyte PCAP/CSV archives.
- **Transparency Note:** Synthetic datasets are modeled on the published schemas and statistical properties of CICIDS2017, UNSW-NB15, and LANL, and are always explicitly labeled as **Synthetic** in both API metadata and dashboard badges (`DEMO` / `Synthetic Dataset`).
