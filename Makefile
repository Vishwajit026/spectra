.PHONY: up down restart logs logs-backend logs-frontend shell-backend shell-frontend shell-db migrate makemigrations test test-backend test-frontend lint lint-backend lint-frontend typecheck db-reset clean ci-local demo demo-clean db-backup db-restore

COMPOSE := docker compose

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

restart:
	$(COMPOSE) restart

logs:
	$(COMPOSE) logs -f

logs-backend:
	$(COMPOSE) logs -f backend

logs-frontend:
	$(COMPOSE) logs -f frontend

shell-backend:
	$(COMPOSE) exec backend /bin/sh

shell-frontend:
	$(COMPOSE) exec frontend /bin/sh

shell-db:
	$(COMPOSE) exec timescaledb psql -U postgres -d spectra

db-shell:
	$(COMPOSE) exec timescaledb psql -U postgres -d spectra

migrate:
	$(COMPOSE) exec backend alembic upgrade head

makemigrations:
	$(COMPOSE) exec backend alembic revision --autogenerate -m "$(MSG)"

test: test-backend test-frontend

test-backend:
	cd backend && uv run pytest --cov=app --cov-fail-under=80

test-frontend:
	cd frontend && npm test

dev-frontend:
	docker compose up frontend -d

build-frontend:
	cd frontend && npm run build

lint: lint-backend lint-frontend

lint-backend:
	cd backend && uv run ruff check .

lint-frontend:
	cd frontend && npm run lint

typecheck:
	cd backend && uv run mypy --strict app
	cd frontend && npm run typecheck

db-reset:
	$(COMPOSE) down -v
	$(COMPOSE) up -d timescaledb

clean:
	$(COMPOSE) down -v --remove-orphans

ci-local: lint typecheck test
	cd frontend && npm run build

demo:
	docker compose exec backend python /app/scripts/demo_data.py
	@echo "Demo data loaded. Open http://localhost:3000"

demo-clean:
	docker compose exec timescaledb psql -U postgres -d spectra -c "TRUNCATE flows, alerts RESTART IDENTITY CASCADE;"

db-backup:
	docker compose exec -T timescaledb pg_dump -U postgres -Fc spectra > spectra_backup.dump

db-restore:
	docker compose exec -T timescaledb pg_restore -U postgres -d spectra --clean --if-exists < spectra_backup.dump
