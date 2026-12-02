<p align="center">
  <img src="assets/nxtflow-logo.png" width="440" alt="nxtflow logo" />
</p>

# nxtflow Documentation

Welcome to **`nxtflow`** — an open-source, AI-ready NetFlow v5/v9, IPFIX, and sFlow telemetry platform designed for Docker Compose, Kubernetes, VictoriaLogs, Grafana Loki, ClickHouse, Prometheus, and AI coding assistants.

## Fastest — 60s Setup (Docker Compose)

Launch the full standalone stack (**GoFlow2 + `nxtflow-enricher` + VictoriaLogs (default)/Loki/ClickHouse + Prometheus + Grafana + `nxtflow-mcp`**) in three commands:

```bash
cp .env.example .env
./scripts/up.sh --demo                     # VictoriaLogs (default); or: --backend loki / --backend clickhouse
./scripts/verify-stack.sh                  # or: --backend loki / --backend clickhouse
```

Open **`http://localhost:3000/d/nxtflow-overview`** (`admin` / `nxtflow`) — datasources and the 18-panel dashboard are provisioned automatically.

-> **[Read the complete Docker Compose Deployment Guide](docker-compose.md)**

---

## Interactive Web UI (`nxtflow-ui`)

![nxtflow-ui Overview (Dark Mode)](assets/screenshots/nxtflow-ui-overview.png)

![nxtflow-ui Host Deep-Dive Drawer](assets/screenshots/nxtflow-ui-host-drawer.png)

![nxtflow-ui Overview (Light Mode)](assets/screenshots/nxtflow-ui-light.png)

---

## Live Grafana Dashboard

![nxtflow Grafana Overview](assets/screenshots/grafana-overview.png)

![nxtflow Grafana Flow Analytics](assets/screenshots/grafana-flow-analytics.png)

- [View Full-Page Dashboard Screenshot (PNG)](assets/screenshots/grafana-overview-full.png)

---

## Choose Your Deployment Path

| Path | Best For | Guide |
|---|---|---|
| **Docker Compose** | Single-host homelabs, Docker servers, and 60s evaluations | [Docker Compose Guide](docker-compose.md) |
| **Kubernetes / Helm** | Production clusters (Standalone, Integrated, or Collector-Only) | [Helm Chart Reference](../charts/nxtflow/README.md) · [Deployment Modes](standalone-vs-integrated.md) |
| **Router & Firewall Exporters** | MikroTik, UniFi, pfSense/OPNsense, Cisco IOS-XE, Linux `softflowd` | [Exporter Guides](exporters.md) |
| **CLI, MCP & AI Agents** | Terminal queries (`nxtflow`) and FastMCP tools (`nxtflow-mcp`) | [CLI, MCP Server & AI Skill](ai-integration.md) |

---

## Why `nxtflow`?

Traditional NetFlow stacks either rely on heavy proprietary appliances or explode Loki/Prometheus cardinality when storing per-flow IP pairs as stream labels. **`nxtflow`** defaults to **VictoriaLogs** for high-cardinality speed and tiny RAM footprint while keeping **Grafana Loki** and **ClickHouse** natively supported:

### Real-World Performance & Footprint Comparison

| Metric | VictoriaLogs (Default) | Grafana Loki | ClickHouse |
|---|---|---|---|
| **Interactive Queries (`5m–24h`)** | **76ms–185ms** | 300ms–2s+ | **10ms–60ms** |
| **Long-Range Queries (`7d–30d`)** | **150ms–1.5s** | 5s–30s+ | **10ms–80ms** (30d+ OLAP) |
| **Memory Footprint (RAM)** | **~200–350 MiB** | 1–2 GiB | 1–4 GiB |
| **Architecture** | **Single binary** | Multi-component (or SingleBinary TSDB) | Columnar `MergeTree` server |
| **Cardinality / Series Cap** | **Zero `5,000`-series cap** | `5,000`-series cap (`max_query_series: 5000`) | **Zero series cap** |
| **Default Port / Query Engine** | `:9428` (LogsQL) | `:3100` (LogQL `{job, site, dir}`) | `:8123` (SQL `MergeTree`) |

## Feature Matrix

| Component | Purpose | Interfaces |
|---|---|---|
| `netsampler/goflow2:v2.2.7` | Multi-protocol UDP flow collector (NetFlow v5/v9, IPFIX, sFlow v5) | UDP `:2055`, `:6343`; `-transport=file` JSONL |
| `nxtflow-enricher` | Sampling scaler, `up`/`down`/`lan` classifier, 5-tuple pre-NAT reverse-correlation, 7-tier host resolver, multi-backend shipper | `:8081` (`/ingest`, `/healthz`, `/readyz`), `:9090` (`/metrics`) |
| `nxtflow-ui` | Interactive Kentik/Netdata-style web dashboard (Flow Explorer, Host Deep-Dive drawer, Host Sankey, Host Directory) | `:8080` (Helm `ui.enabled`), `:8082` (Compose `--profile ui`), `/healthz` |
| `docker-compose.yml` | Turnkey Docker Compose stack (GoFlow2, Enricher, Loki/VictoriaLogs/ClickHouse, Prometheus, Grafana, UI, MCP) | `.env.example`, `./scripts/up.sh --backend ...`, `--profile ui`, `--profile demo` |
| `charts/nxtflow` | Multi-backend Helm chart (`standalone`, `integrated`, `collector-only`) | Helm v4, OCI `ghcr.io/nertwork/charts/nxtflow` |
| `nxtflow-overview*.json` | Multi-site Grafana dashboards with click-to-drill-down `dataLinks` and `Host & Flow Deep-Dive` | Grafana 10–13 (`volkovlabs-echarts-panel` + backend plugins) |
| `nxtflow` CLI | Fast terminal traffic inspection with table and `--json` output | 11 subcommands (`status`, `summary`, `top-talkers`, `host`, `sessions`, ...) |
| `nxtflow-mcp` | Read-only FastMCP server (`stdio` and `streamable-http`) | 10 bounded tools + `/healthz` |
| `skills/nxtflow/SKILL.md` | AgentSkills.io portable skill for Gemini, Claude, OpenCode, and Codex | `<150`-token workflow |

## Documentation Map

- [Docker Compose Guide](docker-compose.md) — 60s Quick Start, `.env` reference, router switching, and troubleshooting.
- [System Architecture](architecture.md) — Collector pipeline, 7-tier host resolution, Loki JSON schema, and Prometheus metrics.
- [Standalone vs. Integrated Modes](standalone-vs-integrated.md) — Choosing between Docker Compose, bundled Helm, existing observability integration, and edge collectors.
- [Helm Chart Reference](../charts/nxtflow/README.md) — Chart deployment modes, OCI install commands, and configuration values.
- [Exporter Guides](exporters.md) — Router, firewall, and Linux `softflowd` configuration guides.
- [CLI, MCP Server & AI Skill](ai-integration.md) — Using `nxtflow`, `nxtflow-mcp`, and `SKILL.md` with AI agents.
- [Changelog](../CHANGELOG.md) — Release history and component highlights.

## Quality & Automated Verification

Every release and pull request is validated through automated GitHub Actions checks:

- **Lint, Syntax & Security Audit:** Automated credential, private key, and Python/JSON syntax checks (`scripts/security_audit.py`).
- **Python Lint & Unit Tests:** `ruff` checks and `pytest` suites covering the CLI, enricher, Compose config, and MCP server.
- **Helm Lint, Schema & Template:** Multi-mode `helm lint`, `values.schema.json` validation, `ct lint`, and Kind cluster `helm test` smoke tests.
- **CodeQL & Supply-Chain Security:** Continuous GitHub **CodeQL** analysis (`codeql.yml`), **Dependabot** vulnerability & malware alerts, **Secret Scanning**, and **Private Vulnerability Reporting**.
