"""Lightweight static SPA + API/TAXII reverse-proxy server for port 8501."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import requests
from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIST = os.path.join(ROOT_DIR, "frontend", "dist")
API_BASE = os.environ.get("API_URL", "http://localhost:8000").rstrip("/")

ui_app = FastAPI(title="SENTINEL UI Server", docs_url=None, redoc_url=None)
_SESSION = requests.Session()
if any(h in API_BASE for h in ("localhost", "127.0.0.1", "0.0.0.0", "sentinel", "sentinel.local")):
    _SESSION.trust_env = False


async def _proxy_request(target_url: str, request: Request):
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
        stream=True,
        timeout=300,
    )
    excluded = {"content-encoding", "transfer-encoding", "connection", "content-length"}
    resp_headers = {k: v for k, v in resp.headers.items() if k.lower() not in excluded}
    content_type = resp.headers.get("content-type", "")
    if "text/event-stream" in content_type.lower():
        def _stream_sse():
            try:
                for chunk in resp.iter_content(chunk_size=None):
                    if chunk:
                        yield chunk
            finally:
                resp.close()

        return StreamingResponse(_stream_sse(), status_code=resp.status_code, headers=resp_headers, media_type="text/event-stream")
    data = resp.content
    resp.close()
    return Response(content=data, status_code=resp.status_code, headers=resp_headers)


@ui_app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def proxy_api(path: str, request: Request):
    return await _proxy_request(f"{API_BASE}/api/{path}", request)


@ui_app.api_route("/taxii2/{path:path}", methods=["GET", "POST", "OPTIONS"])
async def proxy_taxii(path: str, request: Request):
    return await _proxy_request(f"{API_BASE}/taxii2/{path}", request)


@ui_app.get("/metrics")
async def proxy_metrics(request: Request):
    return await _proxy_request(f"{API_BASE}/metrics", request)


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
