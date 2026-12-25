# MCP Guard Proxy

**Runtime Agentic Security Firewall, SHA-256 Schema Pinning & GxP Audit Governance for Model Context Protocol (MCP)**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![MCP Spec](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20Guard-0F172A.svg)](https://modelcontextprotocol.io/)
[![Governance](https://img.shields.io/badge/Compliance-OWASP%20MCP%20%7C%20ISO%2042001%20%7C%2021%20CFR%20Part%2011-059669.svg)](#governance--regulatory-alignment)

**MCP Guard Proxy** is a lightweight, transparent `stdio` JSON-RPC 2.0 security and governance gateway that sits between AI Hosts/Agents (Claude Desktop, Cursor, or custom agentic orchestrators) and downstream MCP tool servers.

While pre-deployment evaluation suites test models offline, **MCP Guard Proxy** enforces deterministic runtime guardrails on live tool discovery (`tools/list`) and tool execution (`tools/call`)—stopping **Tool Poisoning**, **Schema "Rug Pull" Mutations**, **Parameter Injection**, and **Unauthorized Privilege Escalation** before they reach enterprise APIs or databases.

---

## Architecture Overview

```mermaid
flowchart LR
    A[AI Host / Autonomous Agent<br/>Claude Desktop / Cursor / Custom] <-->|JSON-RPC 2.0 stdio| B[MCP Guard Proxy]
    subgraph B [MCP Guard Proxy Runtime Firewall]
        direction TB
        C[1. SHA-256 Schema Pinning<br/>pinned_tools.lock.json]
        D[2. Metadata Poisoning &<br/>Zero-Width Unicode Scanner]
        E[3. YAML RBAC & Argument<br/>Injection Firewall]
        F[4. Output Quarantine Wrapper<br/>& Secret Redaction]
    end
    B <-->|Filtered JSON-RPC 2.0| G[Downstream MCP Server<br/>DB / Filesystem / Internal API]
    B --> H[(SQLite Immutable<br/>Audit Trail)]
    H --> I[FastAPI Security Console<br/>& 3-Tab GxP .xlsx Export]