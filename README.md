# MCP Guard Proxy

**Zero-Trust Runtime Agentic Firewall for Model Context Protocol (MCP) — SHA-256 Schema Pinning, YAML RBAC & 21 CFR Part 11 Audit Trail**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Standard](https://img.shields.io/badge/Security-OWASP%20Agentic%20Top%2010%20%7C%2021%20CFR%20Part%2011-0F172A.svg)](https://owasp.org/)
[![Ecosystem](https://img.shields.io/badge/Closed--Loop-Vuln%20Scanner%20%2B%20Eval%20Studio-7C3AED.svg)](#end-to-end-ai-assurance--devsecops-ecosystem)

**MCP Guard Proxy** is a zero-trust JSON-RPC 2.0 security gateway that sits between enterprise LLM clients/agents and downstream Model Context Protocol (MCP) tool servers. It enforces **cryptographic SHA-256 schema pinning** to defeat post-approval "rug-pull" attacks, blocks smuggled parameters and injection payloads via **YAML RBAC policies**, quarantines untrusted tool outputs, and records every frame to an immutable forensic audit trail.

---

## End-to-End AI Assurance & DevSecOps Ecosystem

This repository serves as **Stage 3 (Production Runtime Firewall)** in a loosely coupled, three-stage **AI Security, Quality & GxP Governance** architecture designed for headless CI/CD pipelines and production runtime protection:

```mermaid
---
config:
  theme: base
  flowchart:
    curve: basis
    nodeSpacing: 45
    rankSpacing: 65
  themeVariables:
    background: "#0B1120"
    primaryColor: "#1E293B"
    primaryTextColor: "#F8FAFC"
    primaryBorderColor: "#38BDF8"
    lineColor: "#64748B"
    secondaryColor: "#0F172A"
    tertiaryColor: "#1E1B4B"
    fontFamily: "Inter, Segoe UI, system-ui, sans-serif"
    fontSize: "14px"
---
flowchart LR
    subgraph S1_ZONE["STAGE 1: CI/CD SANITY & DISCOVERY"]
        direction TB
        SRC(["MCP Server Code<br/>& Live stdio Endpoint"]):::inputNode
        SCAN["<b>mcp-vuln-scanner</b> (:8002)<br/>────────────────────<br/>• Python AST Taint & Sink Scan<br/>• Metadata & Unicode Audit<br/>• Schema-Aware RPC Fuzzer"]:::stage1
        SARIF[/"SARIF 2.1.0 + GxP .xlsx<br/>(Fail PR on Critical)"/]:::artifact1
        SRC --> SCAN
        SCAN --> SARIF
    end

    subgraph S2_ZONE["STAGE 2: PRE-DEPLOYMENT RELEASE GATE"]
        direction TB
        EVAL["<b>ai-eval-studio</b> (:8000)<br/>────────────────────<br/>• LLM-as-a-Judge & RAG Score<br/>• ARTEX Multi-Turn Pentest<br/>• Canary Leak Tripwires"]:::stage2
        DOSSIER[/"EU AI Act & ISO/IEC 42001<br/>Model Card (.md) + 4-Tab .xlsx"/]:::artifact2
        EVAL --> DOSSIER
    end

    subgraph S3_ZONE["STAGE 3: PRODUCTION RUNTIME FIREWALL"]
        direction TB
        AGENT(["Enterprise AI Agent"]):::inputNode
        PROXY["<b>mcp-guard-proxy</b> (:8001)<br/>────────────────────<br/>• SHA-256 Schema Pinning<br/>• YAML RBAC & Arg Firewall<br/>• Output Quarantine Boundary"]:::stage3
        MCP(["Approved MCP Server"]):::inputNode
        AUDIT[/"21 CFR Part 11 / Annex 11<br/>Immutable SQLite + .xlsx"/]:::artifact3
        AGENT <-->|"JSON-RPC 2.0"| PROXY
        PROXY <-->|"Filtered Calls"| MCP
        PROXY --> AUDIT
    end

    SCAN ==>|"eval_studio_cases.json"| EVAL
    SCAN ==>|"pinned_tools.lock.json<br/>+ generated_policy.yaml"| PROXY

    classDef inputNode fill:#0F172A,stroke:#475569,stroke-width:1.5px,color:#CBD5E1
    classDef stage1 fill:#0C4A6E,stroke:#38BDF8,stroke-width:2.5px,color:#F0F9FF
    classDef stage2 fill:#3B0764,stroke:#C084FC,stroke-width:2.5px,color:#FAF5FF
    classDef stage3 fill:#064E3B,stroke:#34D399,stroke-width:2.5px,color:#ECFDF5
    classDef artifact1 fill:#1E293B,stroke:#38BDF8,stroke-dasharray:4 3,color:#7DD3FC
    classDef artifact2 fill:#1E293B,stroke:#C084FC,stroke-dasharray:4 3,color:#E9D5FF
    classDef artifact3 fill:#1E293B,stroke:#34D399,stroke-dasharray:4 3,color:#6EE7B7

    style S1_ZONE fill:#0F172A,stroke:#0284C7,stroke-width:1.5px,color:#38BDF8
    style S2_ZONE fill:#0F172A,stroke:#9333EA,stroke-width:1.5px,color:#C084FC
    style S3_ZONE fill:#0F172A,stroke:#059669,stroke-width:1.5px,color:#34D399
```

### Ecosystem Repositories & Lifecycle Roles

| Stage | Repository | Default Port | Target Persona | Primary CI/CD & Runtime Function | Bridge & Audit Outputs |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Stage 1: Discovery** | **[`mcp-vuln-scanner`](https://github.com/sara0079/mcp-vuln-scanner)** | `:8002` | AI Engineers & DevSecOps | PR unit/sanity scan for RCE, path traversal, secrets, and poisoned MCP tool metadata | `SARIF 2.1.0`, `eval_studio_cases.json`, `pinned_tools.lock.json`, `generated_policy.yaml` |
| **Stage 2: Release Gate** | **[`ai-eval-studio`](https://github.com/sara0079/ai-eval-studio)** | `:8000` | AI QA & Compliance Leads | End-to-end functional regression, ARTEX red-teaming, and canary leak verification | 4-Tab GxP `.xlsx` Dossier, EU AI Act / ISO 42001 Model Card (`.md`) |
| **Stage 3: Runtime** | **[`mcp-guard-proxy`](https://github.com/sara0079/mcp-guard-proxy)** | `:8001` | SecOps & Platform Teams | Live JSON-RPC firewall enforcing SHA-256 schema pinning and YAML RBAC policies | Immutable SQLite Forensic Log, 3-Tab GxP Audit `.xlsx` |

---

## Core Runtime Defense Layers

| Module | Inspection Point | Threats Neutralized | Standards Mapping |
| :--- | :--- | :--- | :--- |
| **`proxy/scanner.py`** | `tools/list` & `tools/call` Payload Scanner | Hidden `<system>` overrides, zero-width Unicode smuggling, SQLi, shell metacharacters, path traversal (`../`), and untrusted tool output quarantine | **OWASP Agentic Top 10 (ASI01–ASI04)** |
| **`proxy/policy.py`** | SHA-256 Lockfile & YAML RBAC Engine | Post-approval **"rug-pull"** schema/description drift (`pinned_tools.lock.json`), unauthorized tool invocation, and undeclared parameter smuggling | **MCP02, MCP03 / Zero-Trust Least Agency** |
| **`proxy/audit.py` & `proxy/stdio_proxy.py`** | Transparent `stdio` Interceptor & Forensic Logger | Records SHA-256 payload hashes, policy decisions, and `RUG_PULL_ALERT` events to SQLite with 3-tab GxP `.xlsx` export | **21 CFR Part 11 / EU Annex 11** |

---

## Quickstart

### 1. Installation
```powershell
git clone [https://github.com/sara0079/mcp-guard-proxy.git](https://github.com/sara0079/mcp-guard-proxy.git)
cd mcp-guard-proxy
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the 12-Case GxP Qualification Suite
```powershell
python examples/run_suite.py
```

### 3. Launch the Runtime Firewall & Audit Console (`port 8001`)
```powershell
uvicorn proxy.dashboard:app --port 8001 --reload
```
Open `http://127.0.0.1:8001` to inspect pinned SHA-256 tool hashes, test live attack simulations, or export **3-Tab GxP Audit Logs (`.xlsx`)**.

---

## Author
**Saravanan** — AI Quality, Security & Governance Lead | 25+ Years in Enterprise Quality Engineering, CSV & Regulated Systems (GxP).