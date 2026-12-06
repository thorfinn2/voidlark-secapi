.PHONY: test lint run

test:
	pytest

lint:
	ruff check .
	ruff format --check .
	bandit -r app -c pyproject.toml

run:
	uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-server-header --no-access-log
