# `nxtflow` Helm Chart

<p align="center">
  <img src="https://raw.githubusercontent.com/nertwork/nxtflow/main/assets/nxtflow-icon.png" width="96" alt="nxtflow icon" />
</p>

Multi-protocol **NetFlow v5/v9, IPFIX, and sFlow v5** Kubernetes observability platform pairing upstream [`netsampler/goflow2`](https://github.com/netsampler/goflow2) with `nxtflow-enricher`, multi-backend flow storage (**VictoriaLogs** default, **Grafana Loki**, or **ClickHouse**), Prometheus metrics & alerts, an 18-panel Grafana Sankey dashboard, and the read-only `nxtflow-mcp` server.

---

## Deployment Modes

| Mode | Flags | Components Deployed |
|---|---|---|
| **Standalone (VictoriaLogs, Default)** | `tags.standalone=true`, `storage.backend=victorialogs` (default) | `goflow2`, `nxtflow-enricher`, bundled `victorialogs` (`StatefulSet`), bundled `prometheus`, bundled `grafana` + LogsQL dashboard, `nxtflow-mcp` |
| **Standalone (Loki)** | `tags.standalone=true`, `storage.backend=loki`, `bundled.loki.enabled=true` | `goflow2`, `nxtflow-enricher`, bundled `loki` (SingleBinary), bundled `prometheus`, bundled `grafana` + LogQL dashboard, `nxtflow-mcp` |
| **Standalone (ClickHouse)** | `tags.standalone=true`, `storage.backend=clickhouse`, `bundled.loki.enabled=false` | `goflow2`, `nxtflow-enricher`, bundled `clickhouse` (`StatefulSet`), bundled `prometheus`, bundled `grafana` + SQL dashboard, `nxtflow-mcp` |
| **Integrated** | `tags.standalone=false`, `externalVictoriaLogs.url` / `externalLoki.url` / `externalClickHouse.url` | `goflow2`, `nxtflow-enricher`, `nxtflow-mcp`, `ServiceMonitor`, `PrometheusRule`, Grafana dashboard `ConfigMap` |
| **Collector-Only** | `tags.standalone=false`, external backend URL, `mcp.enabled=false` | Lightweight remote edge collector (`goflow2` + `nxtflow-enricher`) shipping into a central backend |

### Real-World Performance & Footprint Comparison

| Metric | VictoriaLogs (Default) | Grafana Loki | ClickHouse |
|---|---|---|---|
| **Interactive Queries (`5m–24h`)** | **76ms–185ms** | 300ms–2s+ | **10ms–60ms** |
| **Long-Range Queries (`7d–30d`)** | **150ms–1.5s** | 5s–30s+ | **10ms–80ms** (30d+ OLAP) |
| **Memory Footprint (RAM)** | **~200–350 MiB** | 1–2 GiB | 1–4 GiB |
| **Architecture** | **Single binary** | Multi-component (or SingleBinary TSDB) | Columnar `MergeTree` server |
| **Cardinality / Series Cap** | **Zero `5,000`-series cap** | `5,000`-series cap (`max_query_series: 5000`) | **Zero series cap** |

---

## Installation

### Standalone (All-in-One, VictoriaLogs Default)

```bash
helm install nxtflow oci://ghcr.io/nertwork/charts/nxtflow \
  --version 0.2.4 \
  --namespace nxtflow --create-namespace \
  -f https://raw.githubusercontent.com/nertwork/nxtflow/main/examples/values-standalone.yaml
```

### Standalone (Grafana Loki)

```bash
helm install nxtflow oci://ghcr.io/nertwork/charts/nxtflow \
  --version 0.2.4 \
  --namespace nxtflow --create-namespace \
  -f https://raw.githubusercontent.com/nertwork/nxtflow/main/examples/values-loki.yaml
```

### Standalone (ClickHouse)

```bash
helm install nxtflow oci://ghcr.io/nertwork/charts/nxtflow \
  --version 0.2.4 \
  --namespace nxtflow --create-namespace \
  -f https://raw.githubusercontent.com/nertwork/nxtflow/main/examples/values-clickhouse.yaml
```

### Integrated (Existing VictoriaLogs, Loki, or ClickHouse + Prometheus & Grafana)

```bash
helm install nxtflow oci://ghcr.io/nertwork/charts/nxtflow \
  --version 0.2.4 \
  --namespace monitoring \
  -f https://raw.githubusercontent.com/nertwork/nxtflow/main/examples/values-integrated.yaml \
  --set externalVictoriaLogs.url="https://victorialogs.example.com"
```

### Collector-Only (Remote Edge Site)

```bash
helm install nxtflow-edge oci://ghcr.io/nertwork/charts/nxtflow \
  --version 0.2.4 \
  --namespace nxtflow --create-namespace \
  -f https://raw.githubusercontent.com/nertwork/nxtflow/main/examples/values-collector-only.yaml \
  --set collector.site="edge-west" \
  --set externalVictoriaLogs.url="https://victorialogs.example.com"
```

> Keep `collector.service.externalTrafficPolicy=Local` on `LoadBalancer` / `NodePort` services so Kubernetes preserves exporter source IPs without node SNAT.

---

## Key Configuration Values

| Parameter | Default | Description |
|---|---|---|
| `tags.standalone` | `true` | Deploy bundled storage backend, Prometheus, and Grafana (`false` for Integrated / Collector-Only) |
| `storage.backend` | `"victorialogs"` | Active flow storage backend: `"victorialogs"`, `"loki"`, or `"clickhouse"` |
| `collector.site` | `"default"` | Site identifier attached to every flow record (`site`) |
| `collector.job` | `"nxtflow"` | Job label queried by Grafana, `nxtflow` CLI, and `nxtflow-mcp` |
| `collector.service.type` | `LoadBalancer` | Kubernetes Service type exposing UDP `:2055` (NetFlow/IPFIX) and `:6343` (sFlow) |
| `collector.service.externalTrafficPolicy` | `Local` | Preserve router source IP on LoadBalancer/NodePort ingress |
| `enricher.image.repository` | `ghcr.io/nertwork/nxtflow-enricher` | Enricher container image (`tag` defaults to `v<appVersion>`) |
| `enricher.shipper.mode` | `"direct"` | Shipping mode: `"direct"` (HTTP gzip push to active backend), `"alloy"` (Loki-only JSONL + Alloy sidecar), or `"file"` |
| `enricher.classification.localCidrs` | RFC1918 + `fc00::/7` | CIDRs classified as internal/LAN networks |
| `enricher.classification.wanIps` | `[]` | Router WAN IPs so NATed egress/ingress resolves as `up` / `down` |
| `enricher.classification.excludedHosts` | `["multicast", "link-local"]` | Hosts excluded from noisy top-N tables |
| `enricher.netbox.enabled` | `false` | Optional NetBox IPAM reverse resolution sync |
| `externalLoki.url` | `""` | Base URL for an external Loki instance when `storage.backend=loki` and `tags.standalone=false` |
| `externalVictoriaLogs.url` | `""` | Base URL for an external VictoriaLogs instance when `storage.backend=victorialogs` and `tags.standalone=false` |
| `externalClickHouse.url` | `""` | HTTP URL for an external ClickHouse instance when `storage.backend=clickhouse` and `tags.standalone=false` |
| `victorialogs.retentionPeriod` | `"7d"` | Bundled VictoriaLogs retention period |
| `clickhouse.database` | `"nxtflow"` | Bundled ClickHouse database name |
| `mcp.enabled` | `true` | Deploy `nxtflow-mcp` (`streamable-http` on `:8000/mcp`, `/healthz`) |
| `monitoring.serviceMonitor.enabled` | `false` | Create Prometheus Operator `ServiceMonitor` |
| `monitoring.prometheusRule.enabled` | `false` | Create Prometheus Operator `PrometheusRule` alerts |
| `grafana.dashboardConfigMap.enabled` | `false` | Create Grafana sidecar `ConfigMap` in Integrated mode |
| `grafana.sankey.engine` | `"echarts"` | Sankey panel renderer: `"echarts"` (`volkovlabs-echarts-panel`) or `"netsage"` |
| `grafana.plugins` | `["volkovlabs-echarts-panel", "victoriametrics-logs-datasource"]` | Grafana plugins list (include `grafana-clickhouse-datasource` for ClickHouse) |

See [`values.yaml`](values.yaml) and [`values.schema.json`](values.schema.json) for all supported options.

---

## Upgrade & Uninstall

```bash
helm upgrade nxtflow oci://ghcr.io/nertwork/charts/nxtflow --version 0.2.4 -n nxtflow -f values.yaml
helm uninstall nxtflow -n nxtflow
```
