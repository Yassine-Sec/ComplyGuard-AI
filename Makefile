.PHONY: help test test-postgres run dev docker-up docker-down

help:
	@echo "ComplyGuard AI - Development & Due Diligence Automation"
	@echo "=========================================================="
	@echo "  make test        : Run backend, security, and JavaScript verification"
	@echo "  make test-postgres: Include RLS/backup/migration tests (requires app/admin/backup PostgreSQL URLs)"
	@echo "  make run         : Run backend server locally (zero-dependency)"
	@echo "  make docker-up   : Spin up complete containerized stack"
	@echo "  make docker-down : Stop and clean up containers"

test:
	python3 scripts/verify.py

test-postgres:
	python3 scripts/verify.py --require-postgres

run:
	python3 backend/main.py

docker-up:
	docker compose --env-file .env -f docker/docker-compose.yml up --build -d

docker-down:
	docker compose --env-file .env -f docker/docker-compose.yml down
