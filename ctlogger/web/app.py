from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from ctlogger.certstream.monitor import CertStreamMonitor
from ctlogger.config import Settings
from ctlogger.storage.db import DomainStore
from ctlogger.web.backfill_runner import BackfillRunner
from ctlogger.web.event_bus import DashboardEventBus
from ctlogger.web.runtime_controls import RuntimeControls

WEB_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(WEB_DIR / "templates"))


class TldToggleRequest(BaseModel):
    enabled: bool


class SettingsUpdateRequest(BaseModel):
    exclude_wildcards: bool | None = None
    dns_filter_enabled: bool | None = None
    backfill_source: Literal["ctlogs", "postgresql", "http"] | None = None


class BackfillStartRequest(BaseModel):
    source: Literal["ctlogs", "postgresql", "http"] | None = None


def _controls_state(app: FastAPI) -> dict[str, Any]:
    controls: RuntimeControls = app.state.controls
    monitor: CertStreamMonitor | None = app.state.monitor
    runner: BackfillRunner | None = app.state.backfill_runner
    return controls.to_dict(
        monitor_running=monitor.is_running if monitor else False,
        backfill_running=runner.is_running if runner else False,
    )


def create_app(
    settings: Settings,
    store: DomainStore,
    *,
    event_bus: DashboardEventBus | None = None,
    monitor: CertStreamMonitor | None = None,
    backfill_runner: BackfillRunner | None = None,
    controls: RuntimeControls | None = None,
) -> FastAPI:
    resolved_controls = controls or RuntimeControls(settings)
    app = FastAPI(title="CTlogger", version="0.1.0")
    app.state.settings = settings
    app.state.store = store
    app.state.event_bus = event_bus
    app.state.monitor = monitor
    app.state.backfill_runner = backfill_runner
    app.state.controls = resolved_controls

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
                "controls": _controls_state(app),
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
        status["controls"] = _controls_state(app)
        return status

    @app.get("/api/controls")
    async def api_controls() -> dict:
        return _controls_state(app)

    @app.post("/api/controls/monitor/start")
    async def api_monitor_start() -> dict:
        monitor: CertStreamMonitor | None = app.state.monitor
        if monitor is None:
            raise HTTPException(status_code=503, detail="Monitor is not available")
        monitor.start_background()
        return _controls_state(app)

    @app.post("/api/controls/monitor/stop")
    async def api_monitor_stop() -> dict:
        monitor: CertStreamMonitor | None = app.state.monitor
        if monitor is None:
            raise HTTPException(status_code=503, detail="Monitor is not available")
        monitor.stop()
        return _controls_state(app)

    @app.post("/api/controls/backfill/start")
    async def api_backfill_start(body: BackfillStartRequest = BackfillStartRequest()) -> dict:
        runner: BackfillRunner | None = app.state.backfill_runner
        if runner is None:
            raise HTTPException(status_code=503, detail="Backfill runner is not available")
        if not app.state.controls.active_tlds:
            raise HTTPException(status_code=400, detail="Enable at least one TLD before backfill")
        runner.start(source=body.source)
        return _controls_state(app)

    @app.post("/api/controls/backfill/stop")
    async def api_backfill_stop() -> dict:
        runner: BackfillRunner | None = app.state.backfill_runner
        if runner is None:
            raise HTTPException(status_code=503, detail="Backfill runner is not available")
        runner.stop()
        return _controls_state(app)

    @app.patch("/api/controls/tlds/{tld}")
    async def api_toggle_tld(tld: str, body: TldToggleRequest) -> dict:
        try:
            app.state.controls.set_tld_enabled(tld, body.enabled)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _controls_state(app)

    @app.patch("/api/controls/settings")
    async def api_update_settings(body: SettingsUpdateRequest) -> dict:
        controls: RuntimeControls = app.state.controls
        if body.exclude_wildcards is not None:
            controls.exclude_wildcards = body.exclude_wildcards
        if body.dns_filter_enabled is not None:
            controls.dns_filter_enabled = body.dns_filter_enabled
        if body.backfill_source is not None:
            controls.set_backfill_source(body.backfill_source)
        return _controls_state(app)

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
