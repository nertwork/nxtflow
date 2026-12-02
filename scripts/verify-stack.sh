#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CLI_BACKEND=""
ENV_BACKEND="${NXTFLOW_BACKEND:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --backend)
      if [ "$#" -lt 2 ]; then
        echo "Missing value for --backend (expected: loki|victorialogs|clickhouse)" >&2
        exit 2
      fi
      CLI_BACKEND="$2"
      shift 2
      ;;
    --backend=*)
      CLI_BACKEND="${1#*=}"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--backend victorialogs|loki|clickhouse]"
      echo "  --backend  Storage backend to verify (default: \$NXTFLOW_BACKEND or victorialogs)"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
elif [ -f .env.example ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env.example
  set +a
fi

BACKEND="${CLI_BACKEND:-${ENV_BACKEND:-${NXTFLOW_BACKEND:-victorialogs}}}"
BACKEND="$(printf '%s' "$BACKEND" | tr '[:upper:]' '[:lower:]')"
case "$BACKEND" in
  loki|victorialogs|clickhouse)
    ;;
  *)
    echo "Unsupported backend '$BACKEND' (expected: loki, victorialogs, or clickhouse)" >&2
    exit 2
    ;;
esac

LOKI_PORT="${NXTFLOW_LOKI_PORT:-3100}"
VICTORIALOGS_PORT="${NXTFLOW_VICTORIALOGS_PORT:-9428}"
CLICKHOUSE_PORT="${NXTFLOW_CLICKHOUSE_PORT:-8123}"
CH_DB="${NXTFLOW_CLICKHOUSE_DATABASE:-nxtflow}"
CH_TABLE="${NXTFLOW_CLICKHOUSE_TABLE:-flows}"
CH_USER="${NXTFLOW_CLICKHOUSE_USER:-default}"
CH_PASS="${NXTFLOW_CLICKHOUSE_PASSWORD:-nxtflow}"
GRAFANA_PORT="${NXTFLOW_GRAFANA_PORT:-3000}"
PROM_PORT="${NXTFLOW_PROMETHEUS_PORT:-9091}"
ENRICHER_HTTP_PORT="${NXTFLOW_ENRICHER_HTTP_PORT:-8081}"
MCP_PORT="${NXTFLOW_MCP_PORT:-8000}"
NETFLOW_PORT="${NXTFLOW_NETFLOW_PORT:-2055}"
SITE="${NXTFLOW_SITE:-default}"
JOB="${NXTFLOW_JOB:-nxtflow}"
GRAFANA_USER="${NXTFLOW_GRAFANA_ADMIN_USER:-admin}"
GRAFANA_PASS="${NXTFLOW_GRAFANA_ADMIN_PASSWORD:-nxtflow}"

if [ "$BACKEND" = "clickhouse" ]; then
  if [[ ! "$CH_DB" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || [[ ! "$CH_TABLE" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "[FAIL] Invalid ClickHouse identifier: CH_DB='${CH_DB}', CH_TABLE='${CH_TABLE}' (must match ^[A-Za-z_][A-Za-z0-9_]*$)" >&2
    exit 2
  fi
fi

escape_logsql_dq() {
  printf '%s' "$1" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g'
}

wait_http() {
  local name="$1"
  local url="$2"
  local auth="${3:-}"
  local tries=30
  for ((i=1; i<=tries; i++)); do
    if [ -n "$auth" ]; then
      if curl -fsS --max-time 3 -u "$auth" "$url" >/dev/null 2>&1; then
        echo "[OK] $name ($url)"
        return 0
      fi
    else
      if curl -fsS --max-time 3 "$url" >/dev/null 2>&1; then
        echo "[OK] $name ($url)"
        return 0
      fi
    fi
    sleep 2
  done
  echo "[FAIL] Timed out waiting for $name ($url)" >&2
  return 1
}

echo "1. Checking service health endpoints (backend: ${BACKEND})..."
if [ "$BACKEND" = "victorialogs" ]; then
  wait_http "VictoriaLogs" "http://127.0.0.1:${VICTORIALOGS_PORT}/health"
elif [ "$BACKEND" = "clickhouse" ]; then
  wait_http "ClickHouse" "http://127.0.0.1:${CLICKHOUSE_PORT}/ping"
else
  wait_http "Loki" "http://127.0.0.1:${LOKI_PORT}/loki/api/v1/label/site/values"
fi
wait_http "Prometheus" "http://127.0.0.1:${PROM_PORT}/-/ready"
wait_http "Enricher" "http://127.0.0.1:${ENRICHER_HTTP_PORT}/readyz"
wait_http "nxtflow-mcp" "http://127.0.0.1:${MCP_PORT}/healthz"
wait_http "Grafana" "http://127.0.0.1:${GRAFANA_PORT}/api/health"

echo "2. Verifying Grafana datasources and dashboard provisioning..."
if [ "$BACKEND" = "victorialogs" ]; then
  wait_http "Grafana Datasource (VictoriaLogs)" "http://127.0.0.1:${GRAFANA_PORT}/api/datasources/uid/victorialogs" "${GRAFANA_USER}:${GRAFANA_PASS}"
elif [ "$BACKEND" = "clickhouse" ]; then
  wait_http "Grafana Datasource (ClickHouse)" "http://127.0.0.1:${GRAFANA_PORT}/api/datasources/uid/clickhouse" "${GRAFANA_USER}:${GRAFANA_PASS}"
else
  wait_http "Grafana Datasource (Loki)" "http://127.0.0.1:${GRAFANA_PORT}/api/datasources/uid/loki" "${GRAFANA_USER}:${GRAFANA_PASS}"
fi
wait_http "Grafana Datasource (Prometheus)" "http://127.0.0.1:${GRAFANA_PORT}/api/datasources/uid/prometheus" "${GRAFANA_USER}:${GRAFANA_PASS}"
wait_http "Grafana Dashboard (nxtflow-overview)" "http://127.0.0.1:${GRAFANA_PORT}/api/dashboards/uid/nxtflow-overview" "${GRAFANA_USER}:${GRAFANA_PASS}"

echo "3. Sending synthetic NetFlow v9 burst to 127.0.0.1:${NETFLOW_PORT}..."
python3 scripts/demo-flows.py --host 127.0.0.1 --port "${NETFLOW_PORT}" --protocol netflow9 --batch-size 15 --once

echo "4. Waiting for enriched flows in ${BACKEND} (job=\"${JOB}\", site=\"${SITE}\")..."
JOB_ESCAPED="$(escape_logsql_dq "$JOB")"
SITE_ESCAPED="$(escape_logsql_dq "$SITE")"
FOUND=false
for ((i=1; i<=15; i++)); do
  if [ "$BACKEND" = "victorialogs" ]; then
    RESP="$(curl -fsS --max-time 5 -G "http://127.0.0.1:${VICTORIALOGS_PORT}/select/logsql/stats_query" \
      --data-urlencode "query=job:=\"${JOB_ESCAPED}\" site:=\"${SITE_ESCAPED}\" | stats count() as flows" 2>/dev/null || true)"
    if python3 -c '
import json, sys
data = json.loads(sys.argv[1])
res = data.get("data", {}).get("result", [])
total = sum(float(item["value"][1]) for item in res if item.get("value"))
sys.exit(0 if total > 0 else 1)
' "$RESP" 2>/dev/null; then
      FOUND=true
      break
    fi
  elif [ "$BACKEND" = "clickhouse" ]; then
    CH_HEADERS=(-H "X-ClickHouse-User: ${CH_USER}")
    if [ -n "$CH_PASS" ]; then
      CH_HEADERS+=(-H "X-ClickHouse-Key: ${CH_PASS}")
    fi
    RESP="$(curl -fsS --max-time 5 "${CH_HEADERS[@]}" -G \
      --data-urlencode "param_job=${JOB}" \
      --data-urlencode "param_site=${SITE}" \
      --data-urlencode "query=SELECT count() AS flows FROM ${CH_DB}.${CH_TABLE} WHERE job = {job:String} AND site = {site:String} AND ts >= now() - INTERVAL 5 MINUTE FORMAT JSON" \
      "http://127.0.0.1:${CLICKHOUSE_PORT}/" 2>/dev/null || true)"
    if python3 -c '
import json, sys
data = json.loads(sys.argv[1])
rows = data.get("data", [])
total = int(rows[0]["flows"]) if rows else 0
sys.exit(0 if total > 0 else 1)
' "$RESP" 2>/dev/null; then
      FOUND=true
      break
    fi
  else
    RESP="$(curl -fsS --max-time 5 -G "http://127.0.0.1:${LOKI_PORT}/loki/api/v1/query" \
      --data-urlencode "query=count_over_time({job=\"${JOB_ESCAPED}\", site=\"${SITE_ESCAPED}\"}[5m])" 2>/dev/null || true)"
    if python3 -c '
import json, sys
data = json.loads(sys.argv[1])
res = data.get("data", {}).get("result", [])
total = sum(float(item["value"][1]) for item in res if item.get("value"))
sys.exit(0 if total > 0 else 1)
' "$RESP" 2>/dev/null; then
      FOUND=true
      break
    fi
  fi
  sleep 2
done

if [ "$FOUND" != true ]; then
  echo "[FAIL] No enriched flows appeared in ${BACKEND} within 30s" >&2
  exit 1
fi
echo "[OK] Enriched flows confirmed in ${BACKEND}"

CLI_BIN=""
if command -v nxtflow >/dev/null 2>&1; then
  CLI_BIN="nxtflow"
elif [ -x .venv/bin/nxtflow ]; then
  CLI_BIN=".venv/bin/nxtflow"
fi

if [ -n "$CLI_BIN" ]; then
  echo "5. Running ${CLI_BIN} CLI summary against ${BACKEND}..."
  if [ "$BACKEND" = "victorialogs" ]; then
    NXTFLOW_BACKEND=victorialogs NXTFLOW_VICTORIALOGS_URL="http://127.0.0.1:${VICTORIALOGS_PORT}" NXTFLOW_JOB="${JOB}" "$CLI_BIN" status --range 5m
    NXTFLOW_BACKEND=victorialogs NXTFLOW_VICTORIALOGS_URL="http://127.0.0.1:${VICTORIALOGS_PORT}" NXTFLOW_JOB="${JOB}" "$CLI_BIN" summary --range 5m
  elif [ "$BACKEND" = "clickhouse" ]; then
    NXTFLOW_BACKEND=clickhouse NXTFLOW_CLICKHOUSE_URL="http://127.0.0.1:${CLICKHOUSE_PORT}" \
      NXTFLOW_CLICKHOUSE_DATABASE="${CH_DB}" NXTFLOW_CLICKHOUSE_TABLE="${CH_TABLE}" \
      NXTFLOW_CLICKHOUSE_USER="${CH_USER}" NXTFLOW_CLICKHOUSE_PASSWORD="${CH_PASS}" \
      NXTFLOW_JOB="${JOB}" "$CLI_BIN" status --range 5m
    NXTFLOW_BACKEND=clickhouse NXTFLOW_CLICKHOUSE_URL="http://127.0.0.1:${CLICKHOUSE_PORT}" \
      NXTFLOW_CLICKHOUSE_DATABASE="${CH_DB}" NXTFLOW_CLICKHOUSE_TABLE="${CH_TABLE}" \
      NXTFLOW_CLICKHOUSE_USER="${CH_USER}" NXTFLOW_CLICKHOUSE_PASSWORD="${CH_PASS}" \
      NXTFLOW_JOB="${JOB}" "$CLI_BIN" summary --range 5m
  else
    NXTFLOW_BACKEND=loki NXTFLOW_LOKI_URL="http://127.0.0.1:${LOKI_PORT}" NXTFLOW_JOB="${JOB}" "$CLI_BIN" status --range 5m
    NXTFLOW_BACKEND=loki NXTFLOW_LOKI_URL="http://127.0.0.1:${LOKI_PORT}" NXTFLOW_JOB="${JOB}" "$CLI_BIN" summary --range 5m
  fi
fi

echo ""
echo "Verification PASSED (${BACKEND})! Open Grafana: http://localhost:${GRAFANA_PORT}/d/nxtflow-overview"
