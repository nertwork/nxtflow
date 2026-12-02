# Docker Compose Deployment Guide

Run the complete **`nxtflow`** stack on a single Linux, macOS, or homelab Docker host in under 60 seconds — including **GoFlow2**, **`nxtflow-enricher`**, your choice of **VictoriaLogs** (default), **Grafana Loki**, or **ClickHouse**, **Prometheus**, an auto-provisioned 18-panel **Grafana** dashboard, and **`nxtflow-mcp`**.

---

## 60-Second Quick Start

```bash
git clone git@github.com:nertwork/nxtflow.git
cd nxtflow
cp .env.example .env
./scripts/up.sh --demo                              # VictoriaLogs (default)
./scripts/verify-stack.sh
```

To run with **Grafana Loki** or **ClickHouse** instead of VictoriaLogs:

```bash
./scripts/up.sh --backend loki --demo               # or: make up-loki
./scripts/verify-stack.sh --backend loki            # or: make verify-loki

./scripts/up.sh --backend clickhouse --demo         # or: make up-clickhouse
./scripts/verify-stack.sh --backend clickhouse      # or: make verify-clickhouse
```

What those commands do:

1. `cp .env.example .env` creates your local backend, port, site, retention, and credential configuration.
2. `./scripts/up.sh [--backend victorialogs|loki|clickhouse] [--demo]` starts the core stack and selected backend profile plus the `--profile demo` synthetic NetFlow v9 generator so your dashboard populates immediately.
3. `./scripts/verify-stack.sh [--backend victorialogs|loki|clickhouse]` waits for backend, Prometheus, Enricher, MCP, and Grafana health endpoints, verifies Grafana datasource/dashboard provisioning, sends a test NetFlow v9 burst, confirms `job="nxtflow", site="default"` records in the active backend, and prints a live CLI summary.

Open Grafana at **`http://localhost:3000/d/nxtflow-overview`** (default credentials: `admin` / `nxtflow`, or your customized `NXTFLOW_GRAFANA_PORT` / `NXTFLOW_GRAFANA_ADMIN_USER`). Click any source, destination, or port in Grafana to drill into the **`Host & Flow Deep-Dive`** panel via `dataLinks`.

### Optional Interactive Web UI (`nxtflow-ui`, `--profile ui`)

Launch the Kentik/Netdata-style interactive web explorer alongside your stack:

```bash
docker compose --profile ui up -d nxtflow-ui
```

Open **`http://localhost:8082`** (`NXTFLOW_UI_PORT`) for live site/direction/pair filtering in **Flow Explorer** (with `Recent` / `Largest` sorting, `via <nat_dst>` NAT correlation pills, and service port tags), dynamic `?exclude=<host>` filtering (`⊘` **Hide** buttons + **Exclude** chip bar), a **Light/Dark theme toggle** (`☀️`/`🌙` in the top bar), an ECharts Sankey overview, **Host Directory**, and a slide-over **Host Deep-Dive** drawer (observed IPs with `ipinfo.io` lookup, 3-tier Host Traffic Flow Sankey, and 5-tuple sessions).

> **Shortcut `Makefile` targets:** `make up`, `make up-demo`, `make up-loki`, `make up-victorialogs`, `make up-clickhouse`, `make verify`, `make verify-loki`, `make verify-victorialogs`, `make verify-clickhouse`, `make demo`, `make logs`, `make ps`, and `make down` wrap the same Docker Compose workflow.

### Query Without Installing Python Locally

The `nxtflow-mcp` image ships the `nxtflow` CLI inside the container and inherits `NXTFLOW_BACKEND` and backend URLs from `.env`:

```bash
docker compose exec nxtflow-mcp nxtflow status --range 15m
docker compose exec nxtflow-mcp nxtflow summary --range 15m
docker compose exec nxtflow-mcp nxtflow top-talkers 10 --range 15m
```

---

## Choosing a Storage Backend (Performance & Footprint)

| Backend | Compose Flag | Port | Image | `5m–24h` / `7d–30d` Latency | RAM Footprint | Architecture & Series Cap |
|---|---|---|---|---|---|---|
| **VictoriaLogs** (default) | `--backend victorialogs` | `:9428` | `victoriametrics/victoria-logs:v1.24.0-victorialogs` | **76ms–185ms** / **150ms–1.5s** | **~200–350 MiB** | Single binary, **zero `5,000`-series cap** |
| **Loki** | `--backend loki` | `:3100` | `grafana/loki:3.7.10` | 300ms–2s+ / 5s–30s+ | 1–2 GiB | Multi-component / TSDB, `5,000`-series cap |
| **ClickHouse** | `--backend clickhouse` | `:8123` | `clickhouse/clickhouse-server:25.8-alpine` | **10ms–60ms** / **10ms–80ms** (30d+ OLAP) | 1–4 GiB | Columnar `MergeTree` SQL, zero series cap |

---

## Interactive Web UI (`nxtflow-ui`) Screenshots

Start the optional web explorer with `docker compose --profile ui up -d nxtflow-ui` and open **`http://localhost:8082`**:

### Overview, Sankey & Top Talkers (Dark Mode)

![nxtflow-ui Overview (Dark Mode)](assets/screenshots/nxtflow-ui-overview.png)

### Host Deep-Dive Drawer (Observed IPs, Host Sankey & 5-Tuple Sessions)

![nxtflow-ui Host Deep-Dive Drawer](assets/screenshots/nxtflow-ui-host-drawer.png)

### Light Mode Theme

![nxtflow-ui Overview (Light Mode)](assets/screenshots/nxtflow-ui-light.png)

---

## Live Grafana Dashboard Screenshots

Out of the box, Grafana provisions the **VictoriaLogs** and **Prometheus** datasources (plus `victoriametrics-logs-datasource` and `volkovlabs-echarts-panel`) alongside the **18-panel NxtFlow Overview** dashboard (switching automatically when `--backend loki` or `--backend clickhouse` is chosen):

### Overview, KPIs & Traffic Sankey

![nxtflow Grafana Overview](assets/screenshots/grafana-overview.png)

### Flow Analytics, Protocols & Top Talkers

![nxtflow Grafana Flow Analytics](assets/screenshots/grafana-flow-analytics.png)

- [Open Full-Page Dashboard Screenshot (PNG)](assets/screenshots/grafana-overview-full.png)

---

## Stack Architecture

```mermaid
flowchart LR
  Exporters["Routers & Switches / demo-generator<br/>NetFlow v5/v9 · IPFIX · sFlow<br/>UDP :2055 / :6343"] --> GoFlow2["goflow2 (v2.2.7)<br/>raw.jsonl buffer"]
  GoFlow2 -->|goflow2-buffer volume| Enricher["nxtflow-enricher<br/>Direction · Sampling · rDNS · NetBox<br/>:8081 HTTP/Health · :9090 Metrics"]
  Enricher -->|loki / victorialogs / clickhouse| Store["Active Storage Backend<br/>Loki 3.7.10 · VictoriaLogs v1.24.0 · ClickHouse 25.8"]
  Enricher -->|/metrics| Prom["Prometheus v3.16.0<br/>scrapes enricher & goflow2"]
  Store --> Grafana["Grafana 13.3.1<br/>dataLinks + Host & Flow Deep-Dive"]
  Prom --> Grafana
  Store --> UI["nxtflow-ui (--profile ui)<br/>:8082 Interactive Flow Explorer"]
  Store --> MCP["nxtflow-mcp<br/>:8000/mcp streamable-http"]
```

| Service | Container / Image | Purpose |
|---|---|---|
| `init-volumes` | `busybox:1.37` | Initializes ownership on `goflow2-buffer`, `loki-data`, `prometheus-data`, `grafana-data` |
| `goflow2` | `netsampler/goflow2:v2.2.7` | Listens on UDP `:2055` (NetFlow/IPFIX) and `:6343` (sFlow) and writes JSONL to `goflow2-buffer` |
| `enricher` | `ghcr.io/nertwork/nxtflow-enricher` | Tails `raw.jsonl`, classifies `up`/`down`/`lan`, correlates pre-NAT WAN downloads, resolves hostnames, pushes gzip batches |
| `victorialogs` | `victoriametrics/victoria-logs:v1.24.0-victorialogs` | **Default backend**: single-binary high-cardinality log/flow store (`:9428`) |
| `loki` | `grafana/loki:3.7.10` | Optional `--profile loki` SingleBinary TSDB v13 log store with bounded `{job, site, dir}` streams (`:3100`) |
| `clickhouse` | `clickhouse/clickhouse-server:25.8-alpine` | Optional `--profile clickhouse` columnar `MergeTree` SQL store (`:8123`, `nxtflow.flows`) |
| `prometheus` | `quay.io/prometheus/prometheus:v3.16.0` | Scrapes `enricher:9090` (`service="nxtflow-metrics"`) and `goflow2:8080` for collector health panels |
| `grafana` | `grafana/grafana:13.3.1` | Installs required plugins (`volkovlabs-echarts-panel` + backend plugin), provisions active datasource + dashboard |
| `nxtflow-ui` | `ghcr.io/nertwork/nxtflow-mcp` | Optional `--profile ui` interactive Starlette + ECharts telemetry web UI (`:8082` -> `:8080`, `/healthz`) |
| `nxtflow-mcp` | `ghcr.io/nertwork/nxtflow-mcp` | Read-only FastMCP server over `streamable-http` (`:8000/mcp`, `/healthz`) and CLI container |
| `demo-generator` | `ghcr.io/nertwork/nxtflow-enricher` | Optional `--profile demo` service sending synthetic NetFlow v9 traffic every `2s` |

---

## Switching from Demo Traffic to Real Routers

1. **Stop the demo generator** (if started with `--demo`):

   ```bash
   docker compose --profile demo stop demo-generator
   docker compose --profile demo rm -f demo-generator
   ```

2. **Set your site name and bind IP** in `.env` (`NXTFLOW_BIND_IP=0.0.0.0` so LAN/VLAN exporters can reach the host):

   ```dotenv
   NXTFLOW_SITE=home-core
   NXTFLOW_BIND_IP=0.0.0.0
   NXTFLOW_NETFLOW_PORT=2055
   NXTFLOW_SFLOW_PORT=6343
   ```

3. **Customize host classification & aliases** in `docker/enricher/enricher.yaml`:
   - Add your router's external IP(s) to `classification.wanIps`
   - Confirm your internal subnets under `classification.localCidrs`
   - Add friendly device names under `resolution.staticHosts` (for example `"192.168.1.1": "core-router"`)
   - Recreate the enricher so changes take effect:

     ```bash
     docker compose up -d --force-recreate enricher
     ```

4. **Point your router or switch at `<docker-host-ip>:2055` (NetFlow v5/v9/IPFIX) or `:6343` (sFlow v5):**
   - [MikroTik RouterOS v7](../examples/exporters/mikrotik-routeros.rsc) — `/ip traffic-flow` + target UDP `2055`
   - [UniFi Gateways](../examples/exporters/unifi-gateway.md) — Settings -> CyberSecure / Traffic -> NetFlow v9 to `<docker-host-ip>:2055`
   - [pfSense & OPNsense](../examples/exporters/pfsense-opnsense.md) — `softflowd` / `ng_netflow` targeting `<docker-host-ip>:2055`
   - [Cisco IOS-XE](../examples/exporters/cisco-ios-xe.txt) — Flexible NetFlow exporter to `<docker-host-ip>:2055`
   - [Linux `softflowd`](../examples/exporters/softflowd-linux.md) — Host/bridge export with `not port 2055` loop filter

   See [Exporter Guides & Tuning](exporters.md) for sampling rate and firewall tips.

---

## `.env` Configuration Reference

| Variable | Default | Description |
|---|---|---|
| `NXTFLOW_BACKEND` | `victorialogs` | Active storage backend (`victorialogs`, `loki`, or `clickhouse`) |
| `NXTFLOW_SITE` | `default` | `site` label attached to flow records |
| `NXTFLOW_JOB` | `nxtflow` | `job` label (also injected into the Grafana dashboard queries) |
| `NXTFLOW_LOG_LEVEL` | `INFO` | Enricher log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `NXTFLOW_IMAGE_TAG` | `latest` | Container tag for `ghcr.io/nertwork/nxtflow-{enricher,mcp}` |
| `NXTFLOW_BIND_IP` | `0.0.0.0` | Host interface bind IP (`0.0.0.0` for LAN routers, `127.0.0.1` for local-only) |
| `NXTFLOW_NETFLOW_PORT` | `2055` | Host UDP port for NetFlow v5/v9 and IPFIX |
| `NXTFLOW_SFLOW_PORT` | `6343` | Host UDP port for sFlow v5 |
| `NXTFLOW_GRAFANA_PORT` | `3000` | Host HTTP port for Grafana UI (e.g., set `3030` if `3000` is in use) |
| `NXTFLOW_LOKI_PORT` | `3100` | Host HTTP port for Loki API (`--profile loki`) |
| `NXTFLOW_VICTORIALOGS_PORT` | `9428` | Host HTTP port for VictoriaLogs API (default backend) |
| `NXTFLOW_VICTORIALOGS_RETENTION` | `7d` | VictoriaLogs `-retentionPeriod` setting |
| `NXTFLOW_VICTORIALOGS_URL` | `""` | Optional external VictoriaLogs URL (empty uses `http://victorialogs:9428`) |
| `NXTFLOW_CLICKHOUSE_PORT` | `8123` | Host HTTP port for ClickHouse API (`--profile clickhouse`) |
| `NXTFLOW_CLICKHOUSE_DATABASE` | `nxtflow` | ClickHouse database name |
| `NXTFLOW_CLICKHOUSE_TABLE` | `flows` | ClickHouse `MergeTree` table name |
| `NXTFLOW_CLICKHOUSE_USER` | `default` | ClickHouse username |
| `NXTFLOW_CLICKHOUSE_PASSWORD` | `nxtflow` | ClickHouse password for local compose |
| `NXTFLOW_CLICKHOUSE_TTL_DAYS` | `7` | ClickHouse `MergeTree` partition TTL in days |
| `NXTFLOW_CLICKHOUSE_URL` | `""` | Optional external ClickHouse URL (empty uses `http://clickhouse:8123`) |
| `NXTFLOW_PROMETHEUS_PORT` | `9091` | Host HTTP port for Prometheus UI |
| `NXTFLOW_ENRICHER_HTTP_PORT` | `8081` | Host HTTP port for Enricher `/ingest`, `/healthz`, and `/readyz` |
| `NXTFLOW_ENRICHER_METRICS_PORT` | `9090` | Host HTTP port for Enricher `/metrics` |
| `NXTFLOW_GOFLOW2_METRICS_PORT` | `8080` | Host HTTP port for GoFlow2 `/metrics` |
| `NXTFLOW_MCP_PORT` | `8000` | Host HTTP port for `nxtflow-mcp` (`/mcp` and `/healthz`) |
| `NXTFLOW_UI_PORT` | `8082` | Host HTTP port for `nxtflow-ui` interactive web UI (`--profile ui`) |
| `NXTFLOW_GRAFANA_ADMIN_USER` | `admin` | Initial Grafana administrator username |
| `NXTFLOW_GRAFANA_ADMIN_PASSWORD` | `nxtflow` | Initial Grafana administrator password |
| `NXTFLOW_GRAFANA_ANONYMOUS_ENABLED` | `false` | Allow unauthenticated read-only `Viewer` access in Grafana |
| `NXTFLOW_LOKI_RETENTION` | `168h` | Loki TSDB compactor retention period (default 7 days) |
| `NXTFLOW_NETBOX_ENABLED` | `false` | Enable background NetBox IPAM hostname sync in `nxtflow-enricher` |
| `NXTFLOW_NETBOX_URL` | `""` | NetBox base URL when `NXTFLOW_NETBOX_ENABLED=true` |
| `NXTFLOW_NETBOX_TOKEN` | `""` | NetBox API token (`read-only` sufficient) |
| `NXTFLOW_NETBOX_TLS_VERIFY` | `true` | Verify NetBox TLS certificates (`true` or `false`) |
| `NXTFLOW_DEMO_PROTOCOL` | `netflow9` | Protocol used by `demo-generator` (`netflow9` or `netflow5`) |
| `NXTFLOW_DEMO_INTERVAL` | `2` | Seconds between synthetic flow batches |
| `NXTFLOW_DEMO_BATCH_SIZE` | `12` | Flows emitted per batch by `demo-generator` |

---

## Troubleshooting & Clean Teardown

### Port Already in Use (e.g., `3000`, `8080`, or `9090`)

Update the colliding port in `.env` (for example `NXTFLOW_GRAFANA_PORT=3030`) and re-run `./scripts/up.sh`. `docker-compose.yml` interpolates every host port from `.env`.

### No Flows Appearing in Grafana

1. Send a manual synthetic test burst and check backend ingestion:

   ```bash
   ./scripts/verify-stack.sh
   ```

2. If synthetic flows work locally but router flows do not appear:
   - Verify host firewall allows inbound **UDP `2055`** (or `6343` for sFlow) from the router's management/source IP.
   - Check `goflow2` and `enricher` logs:

     ```bash
     docker compose logs --tail=50 goflow2 enricher
     ```

   - Ensure the Grafana **Site** dropdown matches `NXTFLOW_SITE` in `.env`.

### Clean Teardown

Stop containers while keeping backend, Prometheus, and Grafana volumes intact:

```bash
docker compose --profile loki --profile clickhouse --profile ui --profile demo down
```

Stop containers **and delete all persisted volumes** for a fresh start:

```bash
docker compose --profile loki --profile clickhouse --profile ui --profile demo down -v
```
