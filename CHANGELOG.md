# Changelog

All notable changes to `nxtflow` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-01

### Fixed
- **Enricher NDJSON Batch Parser (`parse_goflow2_batch`)**:
  - Replace single-object `json.loads(line)` fallback with a `json.JSONDecoder.raw_decode` loop so concatenated JSON objects on one line (from concurrent `goflow2` `-transport=file` writes) are parsed cleanly instead of incrementing `nxtflow_dropped_flows_total`, while skipping blank lines and counting only genuinely malformed records.

## [0.2.0] - 2026-12-01

### Added
- **Interactive Web Dashboard (`nxtflow-ui`) & Grafana Drill-Down**:
  - Added Starlette + Uvicorn + ECharts web UI (`nxtflow-ui`, `--host`, `--port`, `--backend`, `--config`) with Overview KPIs, bipartite Sankey, server-side `dir`/`peer`/`q` Flow Explorer (with `Recent`/`Largest` sorting, `via <nat_dst>` NAT correlation pills, IP subtitles, and port service labels), Host Directory, and a slide-over Host Deep-Dive drawer (observed IP addresses with `ipinfo.io` lookup for public IPs, 3-tier Host Traffic Flow Sankey, and 5-tuple active sessions).
  - Added `nxtflow-ui` service in Docker Compose (`--profile ui`, `NXTFLOW_UI_PORT=8082`) and Helm chart (`ui.enabled`, `ui.service`, `ui.ingress`).
  - Added Grafana click-to-drill-down `dataLinks` and the `Host & Flow Deep-Dive` panel across Loki, VictoriaLogs, and ClickHouse dashboards.
- **5-Tuple Pre-NAT Reverse-Correlation (`enricher.classification.natCorrelation`)**:
  - Added bounded TTL 5-tuple reverse-correlation in `nxtflow-enricher` (`enabled: true`, `ttlSeconds: 600`, `maxEntries: 100000`, `nxtflow_nat_correlated_flows_total` metric, plus `post_nat_dst_addr` support) so pre-NAT inbound router WAN flows (`external-cdn -> wan-gateway`) correlate back to the originating internal host (`external-cdn -> (via wan-gateway) -> internal-host`) with `nat_dst` preserved.
- **Multi-Backend Storage Support (`loki` | `victorialogs` | `clickhouse`)**:
  - Added stdlib-only VictoriaLogs (`/insert/jsonline` + LogsQL `/select/logsql/*`) and ClickHouse (`MergeTree` HTTP + `FORMAT JSON`) ingestion and query backends across `nxtflow-enricher`, `nxtflow` CLI (`--backend` / `NXTFLOW_BACKEND`), and `nxtflow-mcp`, while keeping `loki` as the zero-regression default.
  - Added `nxtflow_backend_push_requests_total{backend,status}` and `nxtflow_backend_push_errors_total{backend}` Prometheus metrics alongside existing Loki metrics.
  - Added Docker Compose `--profile victorialogs` and `--profile clickhouse` services, dynamic Grafana datasource/dashboard/plugin provisioning (`docker/grafana/entrypoint.sh`), `--backend` support in `scripts/up.sh` and `scripts/verify-stack.sh`, and `Makefile` shortcuts (`up-victorialogs`, `up-clickhouse`, `verify-victorialogs`, `verify-clickhouse`).
  - Added Helm chart `storage.backend` support (`loki`, `victorialogs`, `clickhouse`) with bundled VictoriaLogs/ClickHouse manifests, external TLS/auth config, backend-specific Grafana dashboards (`nxtflow-overview-victorialogs.json`, `nxtflow-overview-clickhouse.json`), and `examples/values-{victorialogs,clickhouse}.yaml`.
  - Updated CI checks and Dependabot (`docker-compose` ecosystem).

## [0.1.0] - 2026-11-17

### Added
- **Collector & Enricher (`nxtflow-enricher`)**:
  - Pairs upstream `netsampler/goflow2:v2.2.7` (`-transport=file`, NetFlow v5/v9, IPFIX, sFlow v5) with a Python enricher supporting concurrent file tailing, stdin, and HTTP `/ingest` (`POST /ingest`, `POST /ingest/goflow2`, `/healthz`, `/readyz`).
  - Scales bytes and packets using flow `sampling_rate` (or configurable `defaultSamplingRate`).
  - Classifies traffic direction (`up`, `down`, `lan`) across IPv4 and IPv6 using configurable `localCidrs`, `wanIps`, and `internalCidrs`.
  - Resolves hosts through a 7-tier pipeline (`staticHosts`, `internalCidrs`, `wanIps`, NetBox IPAM sync, public well-known IPs/CIDRs, and bounded LRU+TTL reverse DNS).
  - Ships enriched 11-field JSON logs in gzip batches to Loki using bounded `{job, site, dir}` stream labels, or writes JSONL for Grafana Alloy sidecars.
  - Exposes Prometheus metrics at `:9090/metrics` (`nxtflow_flows_received_total`, `nxtflow_bytes_total`, `nxtflow_loki_push_requests_total`, `nxtflow_loki_push_errors_total`, `nxtflow_dropped_flows_total`).
- **CLI & AI Integration (`nxtflow`, `nxtflow-mcp`, `skills/nxtflow/SKILL.md`)**:
  - 11-command `nxtflow` CLI (`status`, `summary`, `top-sources`, `top-destinations`, `top-connections`, `top-ports`, `host`, `sessions`, `search`, `directory`, `config`) with 5000-series-safe LogQL queries.
  - `nxtflow-mcp` FastMCP server (`stdio`, `streamable-http`, `sse`) exposing 10 read-only tools and `/healthz`.
- **Dual-Mode Helm Chart (`charts/nxtflow`) & Grafana Dashboard**:
  - Supports `standalone` (bundled Loki 21.3.1, Prometheus 29.47.2, Grafana 14.5.0), `integrated` (external Loki + `ServiceMonitor` + `PrometheusRule` + dashboard ConfigMap), and `collector-only` edge deployments.
  - Multi-site 18-panel Grafana dashboard (`nxtflow-overview.json`) with dynamic `site` discovery, bipartite ECharts Sankey (plus optional `netsage-sankey-panel`), and configurable excluded hosts.
- **CI/CD, Branding & Security Gate**:
  - Vector and PNG branding assets (`assets/nxtflow-icon.*`, `assets/nxtflow-logo.*`).
  - Automated security, credential, and syntax audit (`scripts/security_audit.py`), GitHub Actions CI/Release/Pages workflows, and Helm/Python test suites.
