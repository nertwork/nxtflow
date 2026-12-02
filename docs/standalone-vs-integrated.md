# Standalone vs. Integrated Deployment Modes

The `charts/nxtflow` Helm chart supports three deployment topologies controlled by `tags.standalone`, `storage.backend` (`victorialogs` default, `loki`, or `clickhouse`), and external backend URLs.

## Mode Comparison

| Feature | Standalone (`tags.standalone=true`) | Integrated (`tags.standalone=false`) | Collector-Only (`tags.standalone=false`) |
|---|---|---|---|
| `goflow2` + `nxtflow-enricher` | Deployed | Deployed | Deployed |
| Bundled Storage (`loki` / `victorialogs` / `clickhouse`) | Deployed per `storage.backend` | Disabled (uses `external*`) | Disabled (uses `external*`) |
| Bundled Prometheus | Deployed (server only) | Disabled | Disabled |
| Bundled Grafana + Dashboard | Deployed (`volkovlabs-echarts-panel` + backend plugin) | Disabled | Disabled |
| `ServiceMonitor` & `PrometheusRule` | Optional | Enabled (`monitoring.*.enabled=true`) | Disabled |
| Grafana Dashboard ConfigMap | Auto-provisioned | Enabled (`grafana.dashboardConfigMap.enabled=true`) | Disabled |
| `nxtflow-ui` Web Explorer | Optional (`ui.enabled=true`) | Optional (`ui.enabled=true`) | Disabled |
| `nxtflow-mcp` Server | Enabled | Enabled | Disabled |
| Example Values Files | `values-standalone.yaml`, `values-victorialogs.yaml`, `values-clickhouse.yaml` | `examples/values-integrated.yaml` | `examples/values-collector-only.yaml` |

## Storage Backend Comparison (Performance & Footprint)

| Backend | `storage.backend` | `5m–24h` / `7d–30d` Latency | RAM Footprint | Series Cap & Architecture | Example Values |
|---|---|---|---|---|---|
| **VictoriaLogs** (default) | `victorialogs` | **76ms–185ms** / **150ms–1.5s** | **~200–350 MiB** | Single binary, **zero `5,000`-series cap** | `examples/values-standalone.yaml` |
| **Loki** | `loki` | 300ms–2s+ / 5s–30s+ | 1–2 GiB | Multi-component / TSDB, `5,000`-series cap | `examples/values-loki.yaml` |
| **ClickHouse** | `clickhouse` | **10ms–60ms** / **10ms–80ms** (30d+ OLAP) | 1–4 GiB | Columnar `MergeTree` SQL, zero series cap | `examples/values-clickhouse.yaml` |

## 0. Docker Compose (Single-Host / Homelab)

For single-host Docker setups without Kubernetes, use the root `docker-compose.yml` and `.env.example` — see the full **[Docker Compose Deployment Guide](docker-compose.md)** for the complete `.env` reference, backend switching, and troubleshooting:

```bash
cp .env.example .env
./scripts/up.sh --demo                              # VictoriaLogs (default)
./scripts/up.sh --backend loki --demo               # Grafana Loki
./scripts/up.sh --backend clickhouse --demo         # ClickHouse
./scripts/verify-stack.sh
```

All host ports, `NXTFLOW_BACKEND`, `NXTFLOW_SITE`, retention/TTL settings, and Grafana admin credentials are configured in `.env`. Grafana automatically provisions the active backend datasource (`VictoriaLogs`, `Loki`, or `ClickHouse`) + `Prometheus` alongside the matching `nxtflow-overview` dashboard.

## 1. Standalone Mode

Standalone mode is ideal for personal labs, test clusters, or dedicated monitoring namespaces without an existing observability stack:

```bash
helm install nxtflow oci://ghcr.io/nertwork/charts/nxtflow \
  --namespace nxtflow --create-namespace \
  -f examples/values-standalone.yaml
```

By default (`storage.backend=victorialogs`), this deploys bundled **VictoriaLogs** (`StatefulSet`), minimal `prometheus`, and `grafana` (with `victoriametrics-logs-datasource` + `volkovlabs-echarts-panel`), automatically wired via `secret-grafana-datasources.yaml` (`http://<release>-nxtflow-victorialogs:9428` and `http://<release>-prometheus-server:80`). Use `examples/values-loki.yaml` or `examples/values-clickhouse.yaml` to select Loki or ClickHouse instead.

## 2. Integrated Mode

Use Integrated mode when your cluster already runs Loki, VictoriaLogs, or ClickHouse alongside `kube-prometheus-stack` and Grafana with sidecar discovery:

```bash
helm install nxtflow oci://ghcr.io/nertwork/charts/nxtflow \
  --namespace monitoring \
  -f examples/values-integrated.yaml \
  --set externalVictoriaLogs.url="https://victorialogs.example.com"
```

### Configuration Guardrails

The chart enforces fail-fast checks in `_helpers.tpl`:
- Setting both `tags.standalone=true` and `externalVictoriaLogs.url` / `externalLoki.url` / `externalClickHouse.url` fails immediately to prevent split-brain routing.
- Setting `tags.standalone=false` without the active external backend URL fails unless `enricher.shipper.mode="file"`.
- Enabling `mcp.enabled=true` or `ui.enabled=true` without either bundled storage or the active external backend URL fails immediately.

## 3. Collector-Only Mode (Multi-Site Edge)

Deploy lightweight collectors at remote clusters or branch sites shipping into a central VictoriaLogs (or Loki/ClickHouse) instance:

```bash
helm install nxtflow-branch oci://ghcr.io/nertwork/charts/nxtflow \
  --namespace nxtflow \
  -f examples/values-collector-only.yaml \
  --set collector.site="branch-west" \
  --set externalVictoriaLogs.url="https://victorialogs.example.com"
```

Every site registers dynamically in the Grafana `Site` dropdown (LogsQL field values in VictoriaLogs, `label_values({job="nxtflow"}, site)` in Loki, or `DISTINCT site` in ClickHouse) and appears in `nxtflow status`.

## Sankey Visualization Engine (`echarts` vs. `netsage`)

- **`echarts` (default):** Uses the signed `volkovlabs-echarts-panel` plugin with bipartite node IDs (`s:<src>` -> `d:<dst>`) so bidirectional traffic never triggers ECharts DAG cycle errors.
- **`netsage` (opt-in):** Set `grafana.sankey.engine=netsage` to render the `netsage-sankey-panel` panel JSON (requires `netsage-sankey-panel` installed and allowed under `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS` in your Grafana deployment).

## Interactive Web UI (`ui.enabled`) & Pre-NAT Correlation

- **Interactive Web Explorer (`ui.enabled=true`):** Deploys `nxtflow-ui` on port `8080` (with optional `ui.ingress` and automatic wiring to whichever `storage.backend` is active). Displays the running release version badge in the header and provides live `site`/`dir`/`pair` flow browsing, `via <nat_dst>` NAT correlation pills, Host Deep-Dive drawers with observed IPs + 3-tier Host Sankey, and click-to-pivot 5-tuple sessions alongside Grafana's `dataLinks` and `Host & Flow Deep-Dive` panel.
- **5-Tuple Pre-NAT Reverse-Correlation (`enricher.classification.natCorrelation`):** Enabled by default (`enabled: true`, `ttlSeconds: 600`, `maxEntries: 100000`) in `configmap-enricher.yaml` so pre-NAT router WAN downloads (`external-cdn -> wan-gateway`) correlate back to the internal host (`external-cdn -> (via wan-gateway) -> internal-host`).

## Alloy Sidecar Mode

Set `enricher.shipper.mode=alloy` if you prefer `nxtflow-enricher` to write JSONL files to `/var/log/nxtflow/flows.jsonl` and delegate Loki shipping to a `grafana/alloy` sidecar container.
