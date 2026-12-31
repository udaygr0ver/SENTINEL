"""Lightweight static SPA + API reverse-proxy server for port 8501."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests
from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIST = os.path.join(ROOT_DIR, "frontend", "dist")
API_BASE = os.environ.get("API_URL", "http://localhost:8000").rstrip("/")

ui_app = FastAPI(title="SENTINEL UI Server", docs_url=None, redoc_url=None)
_SESSION = requests.Session()
if any(h in API_BASE for h in ("localhost", "127.0.0.1", "0.0.0.0", "sentinel", "sentinel.local")):
    _SESSION.trust_env = False


@ui_app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_api(path: str, request: Request):
    target_url = f"{API_BASE}/api/{path}"
    body = await request.body()
    headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() not in ("host", "content-length", "connection")
    }
    resp = _SESSION.request(
        method=request.method,
        url=target_url,
        params=request.query_params,
        headers=headers,
        data=body,
        timeout=300,
    )
    excluded = {"content-encoding", "transfer-encoding", "connection", "content-length"}
    resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in excluded}
    return Response(content=resp.content, status_code=resp.status_code, headers=resp_headers)


@ui_app.get("/health")
def ui_health():
    return {"status": "ok", "ui": "react", "api_target": API_BASE}


if os.path.isdir(os.path.join(FRONTEND_DIST, "assets")):
    ui_app.mount("/assets", StaticFiles(directory=os.path.join(FRONTEND_DIST, "assets")), name="assets")


@ui_app.get("/{full_path:path}")
def serve_spa(full_path: str):
    candidate = os.path.join(FRONTEND_DIST, full_path)
    if full_path and os.path.isfile(candidate):
        return FileResponse(candidate)
    return FileResponse(os.path.join(FRONTEND_DIST, "index.html"))
