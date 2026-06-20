from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from ctlogger.certstream.monitor import CertStreamMonitor
from ctlogger.config import Settings
from ctlogger.storage.db import DomainStore
from ctlogger.web.backfill_runner import BackfillRunner
from ctlogger.web.event_bus import DashboardEventBus

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(WEB_DIR / "templates"))


def create_app(
    settings: Settings,
    store: DomainStore,
    *,
    event_bus: DashboardEventBus | None = None,
    monitor: CertStreamMonitor | None = None,
    backfill_runner: BackfillRunner | None = None,
) -> FastAPI:
    app = FastAPI(title="CTlogger", version="0.1.0")
    app.state.settings = settings
    app.state.store = store
    app.state.event_bus = event_bus
    app.state.monitor = monitor
    app.state.backfill_runner = backfill_runner

    static_dir = WEB_DIR / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request) -> HTMLResponse:
        status = store.get_backfill_status()
        return TEMPLATES.TemplateResponse(
            request,
            "dashboard.html",
            {
                "stats": status["stats"],
                "crtsh_progress": status["crtsh"],
                "ctlogs_progress": status["ctlogs"],
                "tlds": settings.tlds,
            },
        )

    @app.get("/domains", response_class=HTMLResponse)
    async def domains_page(
        request: Request,
        tld: str | None = None,
        q: str | None = None,
        since: str | None = None,
        page: int = Query(default=1, ge=1),
    ) -> HTMLResponse:
        result = store.list_domains(tld=tld, query=q, since=since, page=page)
        return TEMPLATES.TemplateResponse(
            request,
            "domains.html",
            {
                "result": result,
                "tld": tld,
                "q": q or "",
                "since": since or "",
                "page": page,
                "tlds": settings.tlds,
            },
        )

    @app.get("/api/stats")
    async def api_stats() -> dict:
        return store.get_stats()

    @app.get("/api/domains")
    async def api_domains(
        tld: str | None = None,
        q: str | None = None,
        since: str | None = None,
        page: int = Query(default=1, ge=1),
        page_size: int = Query(default=50, ge=1, le=500),
    ) -> dict:
        result = store.list_domains(
            tld=tld, query=q, since=since, page=page, page_size=page_size
        )
        return {
            "total": result["total"],
            "page": result["page"],
            "page_size": result["page_size"],
            "pages": result["pages"],
            "items": [
                {
                    "domain": item.domain,
                    "tld": item.tld,
                    "first_seen": item.first_seen,
                    "source": item.source,
                    "issuer_ca": item.issuer_ca,
                    "is_wildcard": item.is_wildcard,
                    "updated_at": item.updated_at,
                }
                for item in result["items"]
            ],
        }

    @app.get("/api/backfill/progress")
    async def api_backfill_progress() -> list[dict]:
        return store.get_backfill_progress()

    @app.get("/api/ctlogs/progress")
    async def api_ctlogs_progress() -> list[dict]:
        return store.get_all_ct_log_progress()

    @app.get("/api/backfill/status")
    async def api_backfill_status() -> dict:
        status = store.get_backfill_status()
        runner: BackfillRunner | None = app.state.backfill_runner
        status["runner_active"] = runner.is_running if runner else False
        return status

    @app.get("/api/live")
    async def api_live(request: Request) -> StreamingResponse:
        bus: DashboardEventBus | None = app.state.event_bus

        async def event_generator():
            if bus is None:
                yield "event: ping\ndata: {}\n\n"
                return
            async_queue = bus.subscribe()
            try:
                while True:
                    if await request.is_disconnected():
                        break
                    event = await async_queue.get()
                    if event is None:
                        break
                    yield f"data: {json.dumps(event)}\n\n"
            finally:
                bus.unsubscribe(async_queue)

        return StreamingResponse(event_generator(), media_type="text/event-stream")

    @app.get("/export.csv")
    async def export_csv(
        tld: str | None = None,
        q: str | None = None,
        since: str | None = None,
    ) -> StreamingResponse:
        csv_data = store.export_csv(tld=tld, query=q, since=since)
        return StreamingResponse(
            iter([csv_data]),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=domains.csv"},
        )

    return app
