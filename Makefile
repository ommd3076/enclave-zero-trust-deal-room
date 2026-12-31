.PHONY: install test build dev-backend dev-frontend up down

PY := backend/.venv/bin/python
PYTEST := backend/.venv/bin/pytest
UVICORN := backend/.venv/bin/uvicorn

install:
	python3 -m venv backend/.venv
	backend/.venv/bin/pip install -r backend/requirements.txt pytest httpx
	cd frontend && npm install

test:
	cd backend && ../$(PYTEST) -v

build:
	cd frontend && npm run build

dev-backend:
	cd backend && ../$(UVICORN) app.main:app --reload --port 8020

dev-frontend:
	cd frontend && npm run dev

up:
	docker compose up --build -d

down:
	docker compose down
