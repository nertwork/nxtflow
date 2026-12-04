# Changelog

All notable changes to `nxtflow` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.5] - 2026-12-04

### Documentation
- **CGNAT / Tailscale Ambiguity**: Added explicit examples to `charts/nxtflow/values.yaml` documenting how to use `extraCidrs` to classify `100.64.0.0/10` as `cgnat` when operating alongside Starlink WAN interfaces, avoiding false-positive Tailscale overlay traffic classification.

## [0.2.4] - 2026-12-02

### Added
- **Version Display Across CLI, MCP, and Web UI**:
  - Added `-V` / `--version` flag to the `nxtflow` CLI (`nxtflow 0.2.4`).
  - Included `"version"` in `nxtflow-mcp` `/healthz` and `nxtflow-ui` `/healthz` & `/api/status` JSON responses.
  - Added a live header version badge (`v0.2.4`) next to the `nxtflow` brand title in `nxtflow-ui`, populated via `textContent` from `/healthz` and `/api/status`.
- **GitHub CodeQL Code Scanning**:
  - Added `.github/workflows/codeql.yml` (`python`, `actions`, `security-and-quality` queries) and hardened existing GitHub Actions workflows with minimal scoped permissions and `env:`-bound variables.

### Security
- **URL Scheme & TLS Hardening**:
  - Added `validate_http_url()` in `nxtflow.config` and enforced `http://`/`https://` scheme validation prior to all `urllib.request.urlopen()` calls across `loki`, `victorialogs`, `clickhouse`, and `nxtflow-enricher` (`NetBoxSync` and `FlowShipper`).
  - Replaced private `ssl._create_unverified_context()` calls with `ssl.create_default_context()` configuration and resolved Ruff `E,F,W,B,S,UP,SIM` code-quality and security checks across `src/nxtflow/`.

## [0.2.3] - 2026-12-02

### Changed
- **Container Security & LTS Updates**:
  - Updated bundled container images in `docker-compose.yml`, `charts/nxtflow/values.yaml`, and documentation: `grafana/grafana:13.3.2`, `grafana/loki:3.7.11`, `busybox:1.38`, and ClickHouse LTS `clickhouse/clickhouse-server:26.8-alpine`.
- **Grouped Dependabot Configuration (`.github/dependabot.yml`)**:
  - Grouped weekly Dependabot updates across `github-actions`, `python-dependencies`, `docker-base-images`, and `docker-compose-images` (while ignoring semver-major jumps on `clickhouse/clickhouse-server` and `mcp`).

### Added
- **Compose ↔ Helm Image Parity Test (`tests/test_compose.py`)**:
  - Added `test_compose_and_helm_backend_image_parity` to verify `victorialogs` and `clickhouse` default image tags remain aligned between `docker-compose.yml` and `charts/nxtflow/values.yaml`.

## [0.2.2] - 2026-12-01

### Changed
- **VictoriaLogs as Default Storage Backend**:
  - Switched the default backend to **VictoriaLogs** (`NXTFLOW_BACKEND=victorialogs`, `storage.backend: "victorialogs"`) across `nxtflow-enricher`, `nxtflow` CLI, `nxtflow-mcp`, `nxtflow-ui`, Docker Compose (`victorialogs` active out of the box; `loki` moved to `--profile loki`), Helm chart (`bundled.loki.enabled: false`, `bundled.victorialogs.enabled: null` with partial-standalone `tags.standalone=false` + `bundled.victorialogs.enabled=true` support, `victoriametrics-logs-datasource` included by default, plus new `examples/values-loki.yaml`), CI workflows, and documentation.
  - Preserved seamless backward compatibility: existing configs specifying `NXTFLOW_LOKI_URL` without `NXTFLOW_VICTORIALOGS_URL` (or `--backend loki` / `--profile loki`) continue working without modification.
  - Added real-world VictoriaLogs vs. Grafana Loki vs. ClickHouse query latency (`76ms–185ms` vs. `300ms–2s+` interactive; `150ms–1.5s` vs. `5s–30s+` over `7d–30d`) and memory footprint (`~200–350 MiB` vs. `1–2 GiB`) benchmarks to the docs.

### Added
- **Backblaze Public CIDR Ranges (`default_cidrs.py`)**:
  - Added `104.153.232.0/21`, `206.190.208.0/20`, and `45.11.36.0/22` alongside `149.137.0.0/16` so Backblaze B2/storage traffic resolves consistently as `backblaze`.

### Fixed
- **Residential & Dynamic ISP PTR Preservation (`simplify_rdns`)**:
  - Prevented residential/dynamic ISP PTR records (e.g., `*.res.spectrum.com`, `*.hsd1.*.comcast.net`, `*.fios.verizon.net`, `cpe-*`, `pool-*`, `dhcp-*`, `dyn-*`) from collapsing unrelated external peers into generic ISP domain labels (`spectrum.com`), preserving each peer's public IP address instead.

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
