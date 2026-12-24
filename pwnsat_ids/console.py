"""The IDS web console.

Deliberately small: a live alert feed, what it is watching, and what it is
forwarding. It is not a second dashboard -- C3 is the dashboard. This is the
detector's own window, for the moments when you need to see what the IDS saw
rather than what the spacecraft said.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

from urllib.parse import parse_qs

from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse

from . import auth
from .alerts import Alert
from .engine import Engine
from .matrix import build_matrix

log = logging.getLogger("pwnsat_ids.console")

WEB_DIR = Path(__file__).resolve().parent / "web"


class AlertFeed:
    """Keeps recent alerts and fans new ones out to open consoles."""

    def __init__(self, keep: int = 500) -> None:
        self._alerts: list[dict] = []
        self._keep = keep
        self._clients: set[WebSocket] = set()
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def recent(self, limit: int = 50) -> list[dict]:
        return self._alerts[-limit:][::-1]

    def publish(self, alert: Alert) -> None:
        """Called from the capture threads, not the event loop."""
        payload = alert.to_dict()
        self._alerts.append(payload)
        del self._alerts[: max(0, len(self._alerts) - self._keep)]
        if self._loop is not None:
            asyncio.run_coroutine_threadsafe(self._broadcast(payload), self._loop)

    async def _broadcast(self, payload: dict) -> None:
        dead = []
        for client in self._clients:
            try:
                await client.send_json(payload)
            except Exception:  # noqa: BLE001
                dead.append(client)
        for client in dead:
            self._clients.discard(client)

    async def register(self, ws: WebSocket) -> None:
        await ws.accept()
        self._clients.add(ws)

    def unregister(self, ws: WebSocket) -> None:
        self._clients.discard(ws)


def build_app(engine: Engine, feed: AlertFeed, status: dict) -> FastAPI:
    app = FastAPI(title="PWNSAT-IDS")

    def require_session(request: Request) -> None:
        if not auth.verify_session(request.cookies.get(auth.COOKIE_NAME)):
            raise HTTPException(status_code=401, detail="login required")

    @app.on_event("startup")
    async def _bind() -> None:
        feed.bind_loop(asyncio.get_running_loop())

    @app.get("/login")
    async def login_page() -> FileResponse:
        return FileResponse(WEB_DIR / "login.html")

    @app.post("/login")
    async def login_submit(request: Request) -> RedirectResponse:
        # Parse the urlencoded body by hand so the login works from a plain
        # <form> without pulling in python-multipart.
        body = (await request.body()).decode("utf-8", "replace")
        candidate = (parse_qs(body).get("passphrase") or [""])[0]
        if not auth.check_passphrase(candidate):
            raise HTTPException(status_code=401, detail="invalid passphrase")
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(
            auth.COOKIE_NAME, auth.issue_session(), httponly=True, samesite="strict"
        )
        return resp

    @app.get("/")
    async def index(request: Request):
        # A browser hitting the root with no session should SEE the login page,
        # not a bare 401 (that is for the APIs).
        if not auth.verify_session(request.cookies.get(auth.COOKIE_NAME)):
            return RedirectResponse("/login", status_code=302)
        return FileResponse(WEB_DIR / "console.html")

    @app.get("/pwnsat.css")
    async def stylesheet() -> FileResponse:
        return FileResponse(WEB_DIR / "pwnsat.css", media_type="text/css")

    @app.get("/api/status")
    async def api_status(_: None = Depends(require_session)) -> JSONResponse:
        return JSONResponse(
            {
                "mode": engine.mode.value,
                "rules": [
                    {"id": r.detection_id, "title": r.title, "attack": r.attack}
                    for r in engine.rules
                ],
                "alert_count": len(engine.alerts),
                **status,
            }
        )

    @app.get("/api/alerts")
    async def api_alerts(
        limit: int = 50, _: None = Depends(require_session)
    ) -> JSONResponse:
        return JSONResponse({"alerts": feed.recent(limit)})

    @app.get("/api/matrix")
    async def api_matrix(_: None = Depends(require_session)) -> JSONResponse:
        return JSONResponse(build_matrix(engine.rules))

    @app.get("/matrix")
    async def matrix_page(request: Request):
        if not auth.verify_session(request.cookies.get(auth.COOKIE_NAME)):
            return RedirectResponse("/login", status_code=302)
        return FileResponse(WEB_DIR / "matrix.html")

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket) -> None:
        if not auth.verify_session(ws.cookies.get(auth.COOKIE_NAME)):
            await ws.close(code=1008)  # policy violation: no session
            return
        await feed.register(ws)
        try:
            while True:
                await ws.receive_text()
        except WebSocketDisconnect:
            feed.unregister(ws)

    return app
