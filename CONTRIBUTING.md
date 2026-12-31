# Contributing to SENTINEL

Thank you for contributing to SENTINEL!

## Pull Request Process

1. Ensure any new Python dependencies are added to `requirements.txt` and frontend dependencies to `frontend/package.json`.
2. If you add or change UI views (`frontend/src/`), API routes (`src/api.py`), collectors (`src/collectors/`), or Docker/deployment behavior (`Dockerfile`, `docker-compose.yml`, `scripts/`), update `README.md` and the corresponding guide in `docs/`.
3. Verify the frontend TypeScript check and build (`npx tsc --noEmit && npm run build`) when modifying `frontend/`.
4. Verify the full test suite passes (`pytest -v` or `docker exec sentinel_api pytest -v`).

## Adding Parsers & Cloud / Host Collectors
If you add a new log parser, SSH scraper, or cloud provider connector, include mocked unit tests and FastAPI `TestClient` tests in `tests/` so CI passes deterministically without external credentials or network dependencies.
