"""FastAPI CSP report ingestion endpoints."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .store import CspStore


def _extract_reports(payload):
    if isinstance(payload, list):
        reports = []
        for item in payload:
            if isinstance(item, dict) and "body" in item:
                reports.append(item["body"])
            else:
                reports.append(item)
        return reports
    if isinstance(payload, dict) and "csp-report" in payload:
        return [payload]
    if isinstance(payload, dict):
        return [payload]
    raise ValueError("CSP payload must be an object or array")


def create_app(store=None):
    store = store or CspStore()
    app = FastAPI(title="infra-csp-report-collector", version="0.1.0")
    app.state.store = store

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/csp-report")
    async def ingest(request: Request):
        try:
            payload = await request.json()
            reports = _extract_reports(payload)
            result = store.ingest(reports)
        except Exception as exc:
            return JSONResponse(status_code=400, content={"error": str(exc)})
        return {"accepted": True, **result}

    @app.get("/summary")
    async def summary():
        return store.summary()

    @app.get("/reports")
    async def reports(limit: int = 100):
        return {"reports": store.list_reports(limit)}

    return app
