#!/bin/sh
set -eu

BACKEND="$(printf '%s' "${NXTFLOW_BACKEND:-victorialogs}" | tr '[:upper:]' '[:lower:]')"
JOB_NAME="${NXTFLOW_JOB:-nxtflow}"

SRC_DASH_DIR="/etc/grafana/dashboards-src"
DST_DASH_DIR="/var/lib/grafana/dashboards"
DST_DASH="${DST_DASH_DIR}/nxtflow-overview.json"
SRC_PROV_DIR="/etc/grafana/provisioning-src"
SRC_DS_DIR="/etc/grafana/datasources-src"
DST_PROV_DIR="/var/lib/grafana/provisioning"

escape_sed_repl() {
  printf '%s' "$1" | tr -d '\r\n' | sed 's/[\\/&|]/\\&/g'
}

escape_yaml_dq() {
  printf '%s' "$1" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g' | sed 's/[\\/&|]/\\&/g'
}

validate_ident() {
  case "$2" in
    ""|[!A-Za-z_]*|*[!A-Za-z0-9_]*)
      echo "Invalid $1 '$2': must match ^[A-Za-z_][A-Za-z0-9_]*$" >&2
      exit 1
      ;;
  esac
}

mkdir -p "${DST_DASH_DIR}" "${DST_PROV_DIR}/datasources" "${DST_PROV_DIR}/dashboards"

if [ -d "${SRC_PROV_DIR}/dashboards" ]; then
  cp -f "${SRC_PROV_DIR}/dashboards/"*.yaml "${DST_PROV_DIR}/dashboards/"
fi

rm -f "${DST_PROV_DIR}/datasources/"*.yaml "${DST_DASH_DIR}/"*.json

ensure_plugin() {
  plugin="$1"
  current="${GF_INSTALL_PLUGINS:-volkovlabs-echarts-panel}"
  case ",${current}," in
    *",${plugin},"*) ;;
    *)
      if [ -n "${current}" ]; then
        GF_INSTALL_PLUGINS="${current},${plugin}"
      else
        GF_INSTALL_PLUGINS="${plugin}"
      fi
      ;;
  esac
  export GF_INSTALL_PLUGINS
}

case "${BACKEND}" in
  loki)
    SRC_DS="${SRC_PROV_DIR}/datasources/datasources.yaml"
    SRC_DASH="${SRC_DASH_DIR}/nxtflow-overview.json"
    if [ -f "${SRC_DS}" ]; then
      cp -f "${SRC_DS}" "${DST_PROV_DIR}/datasources/datasources.yaml"
    fi
    ;;
  victorialogs)
    ensure_plugin "victoriametrics-logs-datasource"
    SRC_DS="${SRC_DS_DIR}/victorialogs.yaml"
    SRC_DASH="${SRC_DASH_DIR}/nxtflow-overview-victorialogs.json"
    VL_URL="${NXTFLOW_VICTORIALOGS_URL:-http://victorialogs:9428}"
    if [ -f "${SRC_DS}" ]; then
      sed "s|__VICTORIALOGS_URL__|$(escape_yaml_dq "${VL_URL}")|g" \
        "${SRC_DS}" > "${DST_PROV_DIR}/datasources/datasources.yaml"
    fi
    ;;
  clickhouse)
    ensure_plugin "grafana-clickhouse-datasource"
    SRC_DS="${SRC_DS_DIR}/clickhouse.yaml"
    SRC_DASH="${SRC_DASH_DIR}/nxtflow-overview-clickhouse.json"
    CH_URL="${NXTFLOW_CLICKHOUSE_URL:-http://clickhouse:8123}"
    CH_PROTO="http"
    case "${CH_URL}" in
      https://*)
        CH_SECURE="true"
        CH_DEFAULT_PORT="8443"
        CH_REST="${CH_URL#https://}"
        ;;
      http://*)
        CH_SECURE="false"
        CH_DEFAULT_PORT="8123"
        CH_REST="${CH_URL#http://}"
        ;;
      *)
        CH_SECURE="false"
        CH_DEFAULT_PORT="8123"
        CH_REST="${CH_URL}"
        ;;
    esac
    CH_HOSTPORT="${CH_REST%%/*}"
    case "${CH_HOSTPORT}" in
      \[*\]:*)
        CH_HOST="${CH_HOSTPORT#\[}"
        CH_HOST="${CH_HOST%%\]:*}"
        CH_PORT="${CH_HOSTPORT##*\]:}"
        [ -n "${CH_PORT}" ] || CH_PORT="${CH_DEFAULT_PORT}"
        ;;
      \[*\])
        CH_HOST="${CH_HOSTPORT#\[}"
        CH_HOST="${CH_HOST%\]}"
        CH_PORT="${CH_DEFAULT_PORT}"
        ;;
      *:*)
        CH_HOST="${CH_HOSTPORT%:*}"
        CH_PORT="${CH_HOSTPORT##*:}"
        [ -n "${CH_PORT}" ] || CH_PORT="${CH_DEFAULT_PORT}"
        ;;
      *)
        CH_HOST="${CH_HOSTPORT}"
        CH_PORT="${CH_DEFAULT_PORT}"
        ;;
    esac
    CH_DB="${NXTFLOW_CLICKHOUSE_DATABASE:-nxtflow}"
    validate_ident "NXTFLOW_CLICKHOUSE_DATABASE" "${CH_DB}"
    CH_USER="${NXTFLOW_CLICKHOUSE_USER:-default}"
    CH_PASS="${NXTFLOW_CLICKHOUSE_PASSWORD:-nxtflow}"
    if [ -f "${SRC_DS}" ]; then
      sed \
        -e "s|__CLICKHOUSE_HOST__|$(escape_yaml_dq "${CH_HOST}")|g" \
        -e "s|__CLICKHOUSE_PORT__|$(escape_sed_repl "${CH_PORT}")|g" \
        -e "s|__CLICKHOUSE_PROTOCOL__|$(escape_yaml_dq "${CH_PROTO}")|g" \
        -e "s|__CLICKHOUSE_SECURE__|${CH_SECURE}|g" \
        -e "s|__CLICKHOUSE_USER__|$(escape_yaml_dq "${CH_USER}")|g" \
        -e "s|__CLICKHOUSE_DATABASE__|$(escape_yaml_dq "${CH_DB}")|g" \
        -e "s|__CLICKHOUSE_PASSWORD__|$(escape_yaml_dq "${CH_PASS}")|g" \
        "${SRC_DS}" > "${DST_PROV_DIR}/datasources/datasources.yaml"
    fi
    ;;
  *)
    echo "Unsupported NXTFLOW_BACKEND '${BACKEND}' (expected: loki, victorialogs, or clickhouse)" >&2
    exit 1
    ;;
esac

if [ -f "${SRC_DASH}" ]; then
  ESCAPED_JOB="$(printf '%s' "${JOB_NAME}" | tr -d '\r\n' | sed 's/\\/\\\\/g; s/"/\\"/g' | sed 's/\\/\\\\/g; s/"/\\"/g' | sed 's/[\\/&|]/\\&/g')"
  ESCAPED_JOB_SQ="$(printf '%s' "${JOB_NAME}" | tr -d '\r\n' | sed "s/\\\\/\\\\\\\\/g; s/'/''/g" | sed 's/\\/\\\\/g; s/"/\\"/g' | sed 's/[\\/&|]/\\&/g')"
  CH_DB_VAL="${NXTFLOW_CLICKHOUSE_DATABASE:-nxtflow}"
  CH_TBL_VAL="${NXTFLOW_CLICKHOUSE_TABLE:-flows}"
  validate_ident "NXTFLOW_CLICKHOUSE_DATABASE" "${CH_DB_VAL}"
  validate_ident "NXTFLOW_CLICKHOUSE_TABLE" "${CH_TBL_VAL}"
  CH_DB_REF="$(escape_sed_repl "${CH_DB_VAL}")"
  CH_TBL_REF="$(escape_sed_repl "${CH_TBL_VAL}")"
  sed \
    -e 's/\${DS_LOKI}/loki/g' \
    -e 's/\${DS_VICTORIALOGS}/victorialogs/g' \
    -e 's/\${DS_CLICKHOUSE}/clickhouse/g' \
    -e 's/\${DS_PROMETHEUS}/prometheus/g' \
    -e 's/job=\\"nxtflow\\"/job=\\"'"${ESCAPED_JOB}"'\\"/g' \
    -e 's/job:=\\"nxtflow\\"/job:=\\"'"${ESCAPED_JOB}"'\\"/g' \
    -e "s/job = 'nxtflow'/job = '${ESCAPED_JOB_SQ}'/g" \
    -e "s/nxtflow\.flows/${CH_DB_REF}.${CH_TBL_REF}/g" \
    "${SRC_DASH}" > "${DST_DASH}.tmp"
  mv "${DST_DASH}.tmp" "${DST_DASH}"
fi

exec /run.sh "$@"
