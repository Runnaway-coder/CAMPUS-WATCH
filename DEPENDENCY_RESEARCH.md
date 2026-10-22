# Dependency verification snapshot

**Checked 2026-10-04.** These are the versions selected for this release candidate after checking upstream release notes and PyPI metadata; re-run dependency and vulnerability checks before each deployment.

| Package | Selected | Source |
|---|---:|---|
| FastAPI | 0.142.2 | https://fastapi.tiangolo.com/release-notes/ and https://pypi.org/pypi/fastapi/0.142.2/json |
| Starlette | 1.7.0 | https://starlette.dev/release-notes/ and https://pypi.org/pypi/starlette/1.7.0/json |
| Uvicorn | 0.54.0 | https://pypi.org/pypi/uvicorn/json |
| Pydantic | 2.13.5 | https://pypi.org/pypi/pydantic/json |
| python-dotenv | 1.2.4 | https://pypi.org/pypi/python-dotenv/json |
| Scapy (optional sensor extra) | 2.8.0 | https://pypi.org/pypi/scapy/json |
| pytest (development) | 9.1.1 | https://pypi.org/pypi/pytest/json |
| httpx2 (development TestClient backend) | 2.13.1 | https://pypi.org/pypi/httpx2/json |
| Ruff (development) | 0.16.10 | https://pypi.org/pypi/ruff/json |

The Starlette 1.7.0 upstream metadata documents `httpx2` as its TestClient backend. FastAPI 0.142.2 declares a compatible Starlette floor (`>=0.46.0`); Starlette 1.7.0 is explicitly pinned in the tested environment and generated locks.

`pip-audit -r requirements-prod.lock` reported **no known vulnerabilities** at the time checked. This is a point-in-time advisory lookup, not a security certification or guarantee against undisclosed/future vulnerabilities.
