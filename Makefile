SHELL := /bin/bash

.PHONY: up up-demo up-loki up-victorialogs up-clickhouse down logs ps demo verify verify-loki verify-victorialogs verify-clickhouse test lint audit compose-check

up:
	./scripts/up.sh

up-demo:
	./scripts/up.sh --demo

up-loki:
	./scripts/up.sh --backend loki

up-victorialogs:
	./scripts/up.sh --backend victorialogs

up-clickhouse:
	./scripts/up.sh --backend clickhouse

down:
	docker compose --profile loki --profile clickhouse --profile ui --profile demo down

logs:
	docker compose logs -f --tail=100

ps:
	docker compose ps

demo:
	python3 scripts/demo-flows.py --once

verify:
	./scripts/verify-stack.sh

verify-loki:
	./scripts/verify-stack.sh --backend loki

verify-victorialogs:
	./scripts/verify-stack.sh --backend victorialogs

verify-clickhouse:
	./scripts/verify-stack.sh --backend clickhouse

compose-check:
	docker compose --env-file .env.example config -q
	docker compose --env-file .env.example --profile loki config -q
	docker compose --env-file .env.example --profile clickhouse config -q
	docker compose --env-file .env.example --profile ui config -q

test:
	pytest -v

lint:
	ruff check src tests scripts .github/scripts

audit:
	python3 scripts/security_audit.py
