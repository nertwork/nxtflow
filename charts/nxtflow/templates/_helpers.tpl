{{/*
Expand the name of the chart.
*/}}
{{- define "nxtflow.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "nxtflow.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "nxtflow.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "nxtflow.labels" -}}
helm.sh/chart: {{ include "nxtflow.chart" . }}
{{ include "nxtflow.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "nxtflow.selectorLabels" -}}
app.kubernetes.io/name: {{ include "nxtflow.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Active storage backend ("victorialogs" | "loki" | "clickhouse").
*/}}
{{- define "nxtflow.storageBackend" -}}
{{- (.Values.storage).backend | default "victorialogs" -}}
{{- end }}

{{/*
Subchart and bundled storage enablement helpers matching Helm v4 tags.standalone + condition precedence.
*/}}
{{- define "nxtflow.lokiBundled" -}}
{{- $b := .Values.bundled | default dict -}}
{{- $c := $b.loki | default dict -}}
{{- if and (hasKey $c "enabled") (not (kindIs "invalid" $c.enabled)) -}}
{{- ternary "true" "" $c.enabled -}}
{{- else if eq (include "nxtflow.storageBackend" .) "loki" -}}
{{- ternary "true" "" .Values.tags.standalone -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.victorialogsBundled" -}}
{{- $b := .Values.bundled | default dict -}}
{{- $c := $b.victorialogs | default dict -}}
{{- if eq (include "nxtflow.storageBackend" .) "victorialogs" -}}
{{- if and (hasKey $c "enabled") (not (kindIs "invalid" $c.enabled)) -}}
{{- ternary "true" "" $c.enabled -}}
{{- else -}}
{{- ternary "true" "" .Values.tags.standalone -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseBundled" -}}
{{- $b := .Values.bundled | default dict -}}
{{- $c := $b.clickhouse | default dict -}}
{{- if eq (include "nxtflow.storageBackend" .) "clickhouse" -}}
{{- if and (hasKey $c "enabled") (not (kindIs "invalid" $c.enabled)) -}}
{{- ternary "true" "" $c.enabled -}}
{{- else -}}
{{- ternary "true" "" .Values.tags.standalone -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.prometheusBundled" -}}
{{- $b := .Values.bundled | default dict -}}
{{- $c := $b.prometheus | default dict -}}
{{- if hasKey $c "enabled" -}}
{{- ternary "true" "" $c.enabled -}}
{{- else -}}
{{- ternary "true" "" .Values.tags.standalone -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.grafanaBundled" -}}
{{- $b := .Values.bundled | default dict -}}
{{- $c := $b.grafana | default dict -}}
{{- if hasKey $c "enabled" -}}
{{- ternary "true" "" $c.enabled -}}
{{- else -}}
{{- ternary "true" "" .Values.tags.standalone -}}
{{- end -}}
{{- end }}

{{/*
Effective Loki URL (bundled SingleBinary service or external URL).
*/}}
{{/*
Subchart service names honoring subchart fullname logic when release name includes subchart name.
*/}}
{{- define "nxtflow.bundledLokiService" -}}
{{- $loki := .Values.loki | default dict -}}
{{- if $loki.fullnameOverride -}}
{{- $loki.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default "loki" $loki.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.bundledPrometheusService" -}}
{{- $prom := .Values.prometheus | default dict -}}
{{- $srv := $prom.server | default dict -}}
{{- if $srv.fullnameOverride -}}
{{- $srv.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default "prometheus" $prom.nameOverride -}}
{{- $promFull := "" -}}
{{- if $prom.fullnameOverride -}}
{{- $promFull = $prom.fullnameOverride -}}
{{- else if contains $name .Release.Name -}}
{{- $promFull = .Release.Name -}}
{{- else -}}
{{- $promFull = printf "%s-%s" .Release.Name $name -}}
{{- end -}}
{{- printf "%s-%s" $promFull (default "server" $srv.name) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.bundledGrafanaService" -}}
{{- $graf := .Values.grafana | default dict -}}
{{- if $graf.fullnameOverride -}}
{{- $graf.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default "grafana" $graf.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.bundledVictorialogsService" -}}
{{- printf "%s-victorialogs" (include "nxtflow.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{- define "nxtflow.bundledClickhouseService" -}}
{{- printf "%s-clickhouse" (include "nxtflow.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{/*
Effective CA file path for external backend TLS (defaults to mounted ConfigMap path when existingCaConfigMap is set).
*/}}
{{- define "nxtflow.externalLokiCaFile" -}}
{{- if .Values.externalLoki.tls.caFile -}}
{{- .Values.externalLoki.tls.caFile -}}
{{- else if .Values.externalLoki.tls.existingCaConfigMap -}}
/etc/nxtflow/ca/ca.crt
{{- end -}}
{{- end }}

{{- define "nxtflow.externalVictoriaLogsCaFile" -}}
{{- $tls := (.Values.externalVictoriaLogs).tls | default dict -}}
{{- if $tls.caFile -}}
{{- $tls.caFile -}}
{{- else if $tls.existingCaConfigMap -}}
/etc/nxtflow/ca/ca.crt
{{- end -}}
{{- end }}

{{- define "nxtflow.externalClickHouseCaFile" -}}
{{- $tls := (.Values.externalClickHouse).tls | default dict -}}
{{- if $tls.caFile -}}
{{- $tls.caFile -}}
{{- else if $tls.existingCaConfigMap -}}
/etc/nxtflow/ca/ca.crt
{{- end -}}
{{- end }}

{{- define "nxtflow.effectiveCaFile" -}}
{{- $backend := include "nxtflow.storageBackend" . -}}
{{- if eq $backend "victorialogs" -}}
{{- include "nxtflow.externalVictoriaLogsCaFile" . -}}
{{- else if eq $backend "clickhouse" -}}
{{- include "nxtflow.externalClickHouseCaFile" . -}}
{{- else -}}
{{- include "nxtflow.externalLokiCaFile" . -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.effectiveCaConfigMap" -}}
{{- $backend := include "nxtflow.storageBackend" . -}}
{{- if eq $backend "victorialogs" -}}
{{- ((.Values.externalVictoriaLogs).tls).existingCaConfigMap | default "" -}}
{{- else if eq $backend "clickhouse" -}}
{{- ((.Values.externalClickHouse).tls).existingCaConfigMap | default "" -}}
{{- else -}}
{{- .Values.externalLoki.tls.existingCaConfigMap | default "" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.effectiveTlsInsecureSkipVerify" -}}
{{- $backend := include "nxtflow.storageBackend" . -}}
{{- if eq $backend "victorialogs" -}}
{{- ternary "true" "" (and (not (include "nxtflow.victorialogsBundled" .)) (((.Values.externalVictoriaLogs).tls).insecureSkipVerify)) -}}
{{- else if eq $backend "clickhouse" -}}
{{- ternary "true" "" (and (not (include "nxtflow.clickhouseBundled" .)) (((.Values.externalClickHouse).tls).insecureSkipVerify)) -}}
{{- else -}}
{{- ternary "true" "" (and (not (include "nxtflow.lokiBundled" .)) .Values.externalLoki.tls.insecureSkipVerify) -}}
{{- end -}}
{{- end }}

{{/*
Effective enricher metrics port & listenAddr aligned between Service, containerPort, and enricher.yaml.
*/}}
{{- define "nxtflow.enricherMetricsPort" -}}
{{- $addr := .Values.enricher.metrics.listenAddr | default "0.0.0.0:9090" -}}
{{- if ne $addr "0.0.0.0:9090" -}}
{{- splitList ":" $addr | last -}}
{{- else -}}
{{- .Values.collector.metricsService.enricherPort -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.enricherMetricsListenAddr" -}}
{{- $addr := .Values.enricher.metrics.listenAddr | default "0.0.0.0:9090" -}}
{{- if ne $addr "0.0.0.0:9090" -}}
{{- $addr -}}
{{- else -}}
{{- printf "0.0.0.0:%d" (int .Values.collector.metricsService.enricherPort) -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.enricherHttpPort" -}}
{{- $addr := .Values.enricher.ingest.http.listenAddr | default "0.0.0.0:8081" -}}
{{- splitList ":" $addr | last | default "8081" -}}
{{- end }}

{{- define "nxtflow.lokiUrl" -}}
{{- if include "nxtflow.lokiBundled" . -}}
{{- printf "http://%s:3100" (include "nxtflow.bundledLokiService" .) -}}
{{- else -}}
{{- .Values.externalLoki.url | trimSuffix "/" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.victorialogsUrl" -}}
{{- if include "nxtflow.victorialogsBundled" . -}}
{{- $port := ((.Values.victorialogs).service).port | default 9428 -}}
{{- printf "http://%s:%d" (include "nxtflow.bundledVictorialogsService" .) (int $port) -}}
{{- else -}}
{{- ((.Values.externalVictoriaLogs).url | default "") | trimSuffix "/" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseUrl" -}}
{{- if include "nxtflow.clickhouseBundled" . -}}
{{- $port := ((.Values.clickhouse).service).httpPort | default 8123 -}}
{{- printf "http://%s:%d" (include "nxtflow.bundledClickhouseService" .) (int $port) -}}
{{- else -}}
{{- ((.Values.externalClickHouse).url | default "") | trimSuffix "/" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseDatabase" -}}
{{- if include "nxtflow.clickhouseBundled" . -}}
{{- (.Values.clickhouse).database | default "nxtflow" -}}
{{- else -}}
{{- (.Values.externalClickHouse).database | default "nxtflow" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseTable" -}}
{{- if include "nxtflow.clickhouseBundled" . -}}
{{- (.Values.clickhouse).table | default "flows" -}}
{{- else -}}
{{- (.Values.externalClickHouse).table | default "flows" -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseTtlDays" -}}
{{- if include "nxtflow.clickhouseBundled" . -}}
{{- (.Values.clickhouse).ttlDays | default 7 -}}
{{- else -}}
{{- (.Values.externalClickHouse).ttlDays | default 7 -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseAutoCreateTable" -}}
{{- if include "nxtflow.clickhouseBundled" . -}}
{{- $ch := .Values.clickhouse | default dict -}}
{{- if hasKey $ch "autoCreateTable" -}}
{{- $ch.autoCreateTable -}}
{{- else -}}
true
{{- end -}}
{{- else -}}
{{- $ech := .Values.externalClickHouse | default dict -}}
{{- if hasKey $ech "autoCreateTable" -}}
{{- $ech.autoCreateTable -}}
{{- else -}}
true
{{- end -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseUsername" -}}
{{- if include "nxtflow.clickhouseBundled" . -}}
{{- (.Values.clickhouse).username | default "default" -}}
{{- else -}}
{{- (((.Values.externalClickHouse).auth).username) | default "default" -}}
{{- end -}}
{{- end }}

{{/*
Whether inline Loki credentials require creating a Secret.
*/}}
{{- define "nxtflow.hasInlineLokiAuth" -}}
{{- if and (empty .Values.externalLoki.auth.existingSecret) (or (not (empty .Values.externalLoki.auth.username)) (not (empty .Values.externalLoki.auth.password)) (not (empty .Values.externalLoki.auth.bearerToken))) -}}
true
{{- end -}}
{{- end }}

{{/*
Whether inline VictoriaLogs or ClickHouse credentials require creating a Secret.
*/}}
{{- define "nxtflow.hasInlineVictoriaLogsAuth" -}}
{{- $auth := (.Values.externalVictoriaLogs).auth | default dict -}}
{{- if and (eq (include "nxtflow.storageBackend" .) "victorialogs") (not (include "nxtflow.victorialogsBundled" .)) (empty $auth.existingSecret) (or (not (empty $auth.username)) (not (empty $auth.password)) (not (empty $auth.bearerToken))) -}}
true
{{- end -}}
{{- end }}

{{- define "nxtflow.hasInlineClickHouseAuth" -}}
{{- $backend := include "nxtflow.storageBackend" . -}}
{{- $chBundled := include "nxtflow.clickhouseBundled" . -}}
{{- $auth := (.Values.externalClickHouse).auth | default dict -}}
{{- if eq $backend "clickhouse" -}}
{{- if and $chBundled (not (empty (.Values.clickhouse).password)) -}}
true
{{- else if and (not $chBundled) (empty $auth.existingSecret) (or (not (empty $auth.username)) (not (empty $auth.password))) -}}
true
{{- end -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.hasInlineBackendAuth" -}}
{{- if or (include "nxtflow.hasInlineVictoriaLogsAuth" .) (include "nxtflow.hasInlineClickHouseAuth" .) -}}
true
{{- end -}}
{{- end }}

{{/*
Secret names for backend credentials.
*/}}
{{- define "nxtflow.lokiAuthSecretName" -}}
{{- if .Values.externalLoki.auth.existingSecret -}}
{{- .Values.externalLoki.auth.existingSecret -}}
{{- else -}}
{{- printf "%s-loki-auth" (include "nxtflow.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.victorialogsAuthSecretName" -}}
{{- $auth := (.Values.externalVictoriaLogs).auth | default dict -}}
{{- if $auth.existingSecret -}}
{{- $auth.existingSecret -}}
{{- else -}}
{{- printf "%s-backend-auth" (include "nxtflow.fullname" .) -}}
{{- end -}}
{{- end }}

{{- define "nxtflow.clickhouseAuthSecretName" -}}
{{- $auth := (.Values.externalClickHouse).auth | default dict -}}
{{- if and (not (include "nxtflow.clickhouseBundled" .)) $auth.existingSecret -}}
{{- $auth.existingSecret -}}
{{- else -}}
{{- printf "%s-backend-auth" (include "nxtflow.fullname" .) -}}
{{- end -}}
{{- end }}

{{/*
Fail-fast configuration validation guards.
*/}}
{{- define "nxtflow.validateConfig" -}}
{{- $backend := include "nxtflow.storageBackend" . -}}
{{- if ne $backend "loki" -}}
{{- $b := .Values.bundled | default dict -}}
{{- $lokiCfg := $b.loki | default dict -}}
{{- $lokiExplicitFalse := and (hasKey $lokiCfg "enabled") (not (kindIs "invalid" $lokiCfg.enabled)) (not $lokiCfg.enabled) -}}
{{- $lokiExplicitTrue := and (hasKey $lokiCfg "enabled") (not (kindIs "invalid" $lokiCfg.enabled)) $lokiCfg.enabled -}}
{{- if or (and .Values.tags.standalone (not $lokiExplicitFalse)) $lokiExplicitTrue -}}
{{- fail (printf "Invalid configuration: storage.backend=%s with tags.standalone=%v would deploy the bundled Loki subchart unless bundled.loki.enabled=false is explicitly set. Set bundled.loki.enabled=false so Loki is not accidentally deployed alongside %s." $backend .Values.tags.standalone $backend) -}}
{{- end -}}
{{- end -}}
{{- if eq $backend "loki" -}}
{{- $lokiBundled := include "nxtflow.lokiBundled" . -}}
{{- if and $lokiBundled (not (empty .Values.externalLoki.url)) -}}
{{- fail "Invalid configuration: both bundled Loki (standalone) and externalLoki.url are set. Set tags.standalone=false (or bundled.loki.enabled=false) when using externalLoki.url." -}}
{{- end -}}
{{- if and (not $lokiBundled) (empty .Values.externalLoki.url) (ne .Values.enricher.shipper.mode "file") -}}
{{- fail "Invalid configuration: externalLoki.url is required when bundled Loki is disabled (tags.standalone=false or bundled.loki.enabled=false) and enricher.shipper.mode != file." -}}
{{- end -}}
{{- if and .Values.mcp.enabled (not $lokiBundled) (empty .Values.externalLoki.url) -}}
{{- fail "Invalid configuration: mcp.enabled=true requires either bundled Loki (tags.standalone=true and bundled.loki.enabled=true) or externalLoki.url." -}}
{{- end -}}
{{- else if eq $backend "victorialogs" -}}
{{- $vlBundled := include "nxtflow.victorialogsBundled" . -}}
{{- if and $vlBundled (not (empty ((.Values.externalVictoriaLogs).url))) -}}
{{- fail "Invalid configuration: both bundled VictoriaLogs (standalone) and externalVictoriaLogs.url are set. Set tags.standalone=false (or bundled.victorialogs.enabled=false) when using externalVictoriaLogs.url." -}}
{{- end -}}
{{- if and (not $vlBundled) (empty ((.Values.externalVictoriaLogs).url)) (ne .Values.enricher.shipper.mode "file") -}}
{{- fail "Invalid configuration: externalVictoriaLogs.url is required when bundled VictoriaLogs is disabled and enricher.shipper.mode != file." -}}
{{- end -}}
{{- if and .Values.mcp.enabled (not $vlBundled) (empty ((.Values.externalVictoriaLogs).url)) -}}
{{- fail "Invalid configuration: mcp.enabled=true requires either bundled VictoriaLogs (tags.standalone=true) or externalVictoriaLogs.url." -}}
{{- end -}}
{{- if eq .Values.enricher.shipper.mode "alloy" -}}
{{- fail "Invalid configuration: enricher.shipper.mode=alloy is only supported when storage.backend=loki. Use enricher.shipper.mode=direct for VictoriaLogs." -}}
{{- end -}}
{{- else if eq $backend "clickhouse" -}}
{{- $chBundled := include "nxtflow.clickhouseBundled" . -}}
{{- if and $chBundled (not (empty ((.Values.externalClickHouse).url))) -}}
{{- fail "Invalid configuration: both bundled ClickHouse (standalone) and externalClickHouse.url are set. Set tags.standalone=false (or bundled.clickhouse.enabled=false) when using externalClickHouse.url." -}}
{{- end -}}
{{- if and (not $chBundled) (empty ((.Values.externalClickHouse).url)) (ne .Values.enricher.shipper.mode "file") -}}
{{- fail "Invalid configuration: externalClickHouse.url is required when bundled ClickHouse is disabled and enricher.shipper.mode != file." -}}
{{- end -}}
{{- if and .Values.mcp.enabled (not $chBundled) (empty ((.Values.externalClickHouse).url)) -}}
{{- fail "Invalid configuration: mcp.enabled=true requires either bundled ClickHouse (tags.standalone=true) or externalClickHouse.url." -}}
{{- end -}}
{{- if eq .Values.enricher.shipper.mode "alloy" -}}
{{- fail "Invalid configuration: enricher.shipper.mode=alloy is only supported when storage.backend=loki. Use enricher.shipper.mode=direct for ClickHouse." -}}
{{- end -}}
{{- else -}}
{{- fail (printf "Invalid storage.backend %q: must be one of loki, victorialogs, clickhouse." $backend) -}}
{{- end -}}
{{- if and (eq .Values.collector.goflow2.transport "http") (not .Values.enricher.ingest.http.enabled) -}}
{{- fail "Invalid configuration: collector.goflow2.transport=http requires enricher.ingest.http.enabled=true." -}}
{{- end -}}
{{- if and (eq .Values.collector.goflow2.transport "file") (not .Values.enricher.ingest.file.enabled) -}}
{{- fail "Invalid configuration: collector.goflow2.transport=file requires enricher.ingest.file.enabled=true." -}}
{{- end -}}
{{- if and .Values.mcp.enabled .Values.mcp.ingress.enabled -}}
{{- if empty .Values.mcp.ingress.hosts -}}
{{- fail "Invalid configuration: mcp.ingress.enabled=true requires non-empty mcp.ingress.hosts." -}}
{{- end -}}
{{- range .Values.mcp.ingress.hosts -}}
{{- if or (empty .host) (empty .paths) -}}
{{- fail "Invalid configuration: each entry in mcp.ingress.hosts must specify non-empty host and paths." -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $mAddr := .Values.enricher.metrics.listenAddr | default "0.0.0.0:9090" -}}
{{- if and (ne $mAddr "0.0.0.0:9090") (ne (int .Values.collector.metricsService.enricherPort) 9090) (ne (int (splitList ":" $mAddr | last)) (int .Values.collector.metricsService.enricherPort)) -}}
{{- fail "Invalid configuration: enricher.metrics.listenAddr port conflicts with collector.metricsService.enricherPort." -}}
{{- end -}}
{{- end }}
