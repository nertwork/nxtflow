#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DEMO_MODE=false
BUILD_FLAG=""
CLI_BACKEND=""
ENV_BACKEND="${NXTFLOW_BACKEND:-}"
ENV_IMAGE_TAG="${NXTFLOW_IMAGE_TAG:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --demo)
      DEMO_MODE=true
      shift
      ;;
    --build)
      BUILD_FLAG="--build"
      shift
      ;;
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
      echo "Usage: $0 [--backend victorialogs|loki|clickhouse] [--demo] [--build]"
      echo "  --backend  Storage backend to start (default: \$NXTFLOW_BACKEND or victorialogs)"
      echo "  --demo     Also start the synthetic NetFlow demo-generator profile"
      echo "  --build    Force rebuilding local enricher and mcp images"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [ ! -f .env ]; then
  cp .env.example .env
  echo "Created .env from .env.example"
fi

set -a
# shellcheck disable=SC1091
. ./.env
set +a

BACKEND="${CLI_BACKEND:-${ENV_BACKEND:-${NXTFLOW_BACKEND:-victorialogs}}}"
BACKEND="$(printf '%s' "$BACKEND" | tr '[:upper:]' '[:lower:]')"
case "$BACKEND" in
  loki|victorialogs|clickhouse)
    ;;
  *)
    echo "Unsupported backend '$BACKEND' (expected: victorialogs, loki, or clickhouse)" >&2
    exit 2
    ;;
esac
export NXTFLOW_BACKEND="$BACKEND"
if [ -n "$ENV_IMAGE_TAG" ]; then
  export NXTFLOW_IMAGE_TAG="$ENV_IMAGE_TAG"
fi

COMPOSE_ARGS=()
SCALE_ARGS=()
if [ "$BACKEND" = "loki" ]; then
  COMPOSE_ARGS+=(--profile loki)
  SCALE_ARGS+=(--scale victorialogs=0)
elif [ "$BACKEND" = "clickhouse" ]; then
  COMPOSE_ARGS+=(--profile clickhouse)
  SCALE_ARGS+=(--scale victorialogs=0)
fi

if [ "$DEMO_MODE" = true ]; then
  COMPOSE_ARGS+=(--profile demo)
fi

UP_ARGS=(-d)
if [ -n "$BUILD_FLAG" ]; then
  UP_ARGS+=("$BUILD_FLAG")
fi
if [ "${#SCALE_ARGS[@]}" -gt 0 ]; then
  UP_ARGS+=("${SCALE_ARGS[@]}")
fi

docker compose "${COMPOSE_ARGS[@]}" up "${UP_ARGS[@]}"

GRAFANA_PORT="${NXTFLOW_GRAFANA_PORT:-3000}"
LOKI_PORT="${NXTFLOW_LOKI_PORT:-3100}"
VICTORIALOGS_PORT="${NXTFLOW_VICTORIALOGS_PORT:-9428}"
CLICKHOUSE_PORT="${NXTFLOW_CLICKHOUSE_PORT:-8123}"
PROM_PORT="${NXTFLOW_PROMETHEUS_PORT:-9091}"
MCP_PORT="${NXTFLOW_MCP_PORT:-8000}"
NF_PORT="${NXTFLOW_NETFLOW_PORT:-2055}"
SF_PORT="${NXTFLOW_SFLOW_PORT:-6343}"

echo ""
echo "nxtflow stack is starting (backend: ${BACKEND}):"
echo "  Grafana UI:     http://localhost:${GRAFANA_PORT}/d/nxtflow-overview  (user: ${NXTFLOW_GRAFANA_ADMIN_USER:-admin})"
if [ "$BACKEND" = "victorialogs" ]; then
  echo "  VictoriaLogs:   http://localhost:${VICTORIALOGS_PORT}"
elif [ "$BACKEND" = "clickhouse" ]; then
  echo "  ClickHouse:     http://localhost:${CLICKHOUSE_PORT}  (db: ${NXTFLOW_CLICKHOUSE_DATABASE:-nxtflow}, table: ${NXTFLOW_CLICKHOUSE_TABLE:-flows})"
else
  echo "  Loki API:       http://localhost:${LOKI_PORT}"
fi
echo "  Prometheus UI:  http://localhost:${PROM_PORT}"
echo "  MCP Endpoint:   http://localhost:${MCP_PORT}/mcp"
echo "  NetFlow/IPFIX:  UDP :${NF_PORT}"
echo "  sFlow v5:       UDP :${SF_PORT}"
echo ""
echo "Verify end-to-end with: ./scripts/verify-stack.sh --backend ${BACKEND}"
