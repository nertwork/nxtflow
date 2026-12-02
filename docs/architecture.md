# System Architecture

`nxtflow` separates UDP packet decoding, flow enrichment, storage, and AI querying into clean, bounded-memory stages.

## Data Flow Pipeline

```mermaid
flowchart TD
  A["NetFlow v5/v9 · IPFIX · sFlow Exporters"] -->|UDP 2055 / 6343| B["GoFlow2 v2.2.7 (-transport=file)"]
  B -->|/var/log/goflow2/raw.jsonl| C["nxtflow-enricher"]
  C -->|backend: victorialogs (default)| D2["VictoriaLogs (/insert/jsonline gzip)"]
  C -->|backend: loki| D1["Grafana Loki (/loki/api/v1/push gzip)"]
  C -->|backend: clickhouse| D3["ClickHouse (MergeTree JSONEachRow gzip)"]
  C -->|Shipper mode: alloy| E["Grafana Alloy Sidecar -> Loki"]
  C -->|:9090/metrics| F["Prometheus / ServiceMonitor"]
  D1 --> G["Grafana Dashboard (dataLinks + Host & Flow Deep-Dive)"]
  D2 --> G
  D3 --> G
  D1 --> U["nxtflow-ui (Interactive Explorer & Host Drawer)"]
  D2 --> U
  D3 --> U
  D1 --> H["nxtflow CLI & nxtflow-mcp"]
  D2 --> H
  D3 --> H
```

## Collector & Enricher Wiring

Upstream `netsampler/goflow2:v2.2.7` writes newline-delimited JSON flows via `-transport=file -transport.file=/var/log/goflow2/raw.jsonl` into a shared pod `emptyDir` mounted with `fsGroup: 65533` (`runAsUser: 100`, `runAsGroup: 65533`).

`nxtflow-enricher` concurrently runs:

- **File Tailer (`ingest.file.enabled: true`):** Buffers partial lines until `\n`, tracks inode and byte offset in `positionFile`, automatically handles log truncation (`truncateAtBytes`), and survives pod restarts cleanly.
- **HTTP Ingest (`ingest.http.enabled: true` on `:8081`):** Exposes `POST /ingest`, `POST /ingest/goflow2` (single JSON, array, NDJSON, or gzip; RFC 7230 chunked transfer supported), `GET /healthz`, and `GET /readyz`.

## 5-Tuple Pre-NAT Reverse-Correlation (`classification.natCorrelation`)

Routers exporting NetFlow v9/IPFIX pre-NAT often report outbound flows as `internal-host -> external-cdn` (`192.168.1.50:51234 -> 198.51.100.20:443`) while reporting the return inbound flow against the router's public WAN IP (`198.51.100.20:443 -> 203.0.113.1:51234`, `external-cdn -> wan-gateway`).

When `classification.natCorrelation.enabled: true` (default, `ttlSeconds: 600`, `maxEntries: 100000`), `nxtflow-enricher` pre-indexes outbound private-local flows in each batch into a thread-safe bounded TTL map keyed by `(remote_ip, remote_port, local_port, proto) -> local_ip`. When a matching inbound flow arrives destined for an IP in `classification.wanIps` (or carries `post_nat_dst_addr`), the enricher:

1. Preserves the WAN interface alias in `nat_dst` (for example `"wan-gateway"`).
2. Rewrites `dst_addr` to the correlated internal IP and resolves `dst_host` (for example `"workstation-1"`).
3. Retains `dir: "down"` and increments `nxtflow_nat_correlated_flows_total`.

In `nxtflow-ui`, correlated flows render as `external-cdn -> (via wan-gateway) -> workstation-1` with clickable host pills on every endpoint.

> **Multi-site `wanIps` tip:** Keep `classification.wanIps` scoped strictly to each site's own WAN IPs (put remote sites' public IPs in `resolution.staticHosts` instead) so site-to-site WAN traffic stays classified as `up`/`down` rather than `lan`.

## 7-Tier Host Resolution

For every `src_addr` and `dst_addr`, `nxtflow-enricher` resolves human-readable hostnames in deterministic order:

1. `resolution.staticHosts` (explicit IP-to-hostname overrides)
2. `classification.internalCidrs` (named internal subnets)
3. `classification.wanIps` (router WAN interface aliases)
4. **NetBox IPAM Sync** (optional paginated background sync with non-blocking `/readyz`)
5. **Public Well-Known IPs** (when `resolution.useDefaultCidrs: true`)
6. **Reverse DNS Cache** (bounded LRU+TTL `RDNSCache` with configurable `private` PTR lookup)
7. **Public CIDR Directory** (`103` built-in IPv4/IPv6 cloud, CDN, and DNS ranges)

## Storage Backends (VictoriaLogs vs. Loki vs. ClickHouse)

`nxtflow-enricher`, `nxtflow` CLI, `nxtflow-ui`, and `nxtflow-mcp` share a unified backend factory (`NXTFLOW_BACKEND` = `victorialogs` (default) | `loki` | `clickhouse`):

| Dimension | VictoriaLogs (Default) | Grafana Loki | ClickHouse |
|---|---|---|---|
| **Ingest Endpoint** | `POST /insert/jsonline` (gzip NDJSON) | `POST /loki/api/v1/push` (gzip JSON) | `POST /?query=INSERT+INTO+{db}.{table}+FORMAT+JSONEachRow` (gzip) |
| **Query API** | LogsQL (`/select/logsql/*`) | LogQL (`/loki/api/v1/query*`) | HTTP SQL (`FORMAT JSON`) |
| **Interactive Latency (`5m–24h`)** | **76ms–185ms** | 300ms–2s+ | **10ms–60ms** |
| **Long-Range Latency (`7d–30d`)** | **150ms–1.5s** | 5s–30s+ | **10ms–80ms** (30d+ OLAP) |
| **Memory Footprint (RAM)** | **~200–350 MiB** (single binary) | 1–2 GiB (multi-component / TSDB) | 1–4 GiB (`MergeTree`) |
| **Schema / Series Cap** | `_stream_fields=job,site,dir`, **zero `5,000`-series cap** | `{job, site, dir}` bounded streams (`5,000`-series cap) | `MergeTree` partitioned `toYYYYMMDD(ts)`, TTL `ttlDays` |
| **Auth / Multitenancy** | Basic / Bearer / `AccountID` + `ProjectID` | Basic / Bearer / `X-Scope-OrgID` | `X-ClickHouse-User` / `X-ClickHouse-Key` |

### Loki Stream & JSON Schema

Loki streams use strictly three labels to prevent index cardinality growth:

```text
{job="nxtflow", site="<collector.site>", dir="up|down|lan"}
```

Each JSON log line contains 11 core fields (plus optional `nat_dst` when 5-tuple NAT reverse-correlation matches a WAN download, and optional `sampler_address` when `collector.includeSamplerLabel: true`):

| Field | Type | Description |
|---|---|---|
| `bytes` | integer | Flow byte count scaled by `sampling_rate` |
| `packets` | integer | Flow packet count scaled by `sampling_rate` |
| `src_addr` | string | Source IPv4/IPv6 address |
| `dst_addr` | string | Destination IPv4/IPv6 address |
| `src_host` | string | Resolved source hostname or label |
| `dst_host` | string | Resolved destination hostname or label |
| `nat_dst` | string | Optional original WAN interface alias when pre-NAT correlated |
| `proto` | string | Normalized protocol (`TCP`, `UDP`, `ICMP`, ...) |
| `src_port` | integer | Source TCP/UDP port |
| `dst_port` | integer | Destination TCP/UDP port |
| `dir` | string | Direction (`up`, `down`, or `lan`) |
| `site` | string | Collector site identifier |

## Prometheus Metrics (`:9090/metrics`)

- `nxtflow_flows_received_total{site, dir, proto}` (Counter)
- `nxtflow_bytes_total{site, dir, proto}` (Counter)
- `nxtflow_nat_correlated_flows_total` (Counter)
- `nxtflow_loki_push_requests_total{status}` (Counter)
- `nxtflow_loki_push_errors_total` (Counter)
- `nxtflow_backend_push_requests_total{backend, status}` (Counter)
- `nxtflow_backend_push_errors_total{backend}` (Counter)
- `nxtflow_dropped_flows_total` (Counter)
- `nxtflow_rdns_cache_hits_total` / `nxtflow_rdns_cache_misses_total` (Counters)
- `nxtflow_ring_buffer_size` (Gauge)
- `nxtflow_netbox_hosts_cached` (Gauge) / `nxtflow_netbox_sync_errors_total` (Counter)
