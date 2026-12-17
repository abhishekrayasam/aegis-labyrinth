"""
Drop-in FastAPI / Starlette ASGI Middleware for Aegis Labyrinth Customers.

Usage in any customer Python service:
    from aegis_middleware import AegisLabyrinthMiddleware
    app.add_middleware(
        AegisLabyrinthMiddleware,
        aegis_url="https://aegis.yourdomain.com",
        api_key="agis_live_...",
        fail_open=True,
    )
"""

from __future__ import annotations

import httpx
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response


class AegisLabyrinthMiddleware(BaseHTTPMiddleware):
    def __init__(
        self,
        app,
        aegis_url: str,
        api_key: str,
        timeout_sec: float = 1.5,
        fail_open: bool = True,
    ) -> None:
        super().__init__(app)
        self.aegis_url = aegis_url.rstrip("/")
        self.api_key = api_key
        self.timeout_sec = timeout_sec
        self.fail_open = fail_open

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        body = await request.body()
        client_ip = request.client.host if request.client else "127.0.0.1"

        payload = {
            "source_ip": client_ip,
            "agent_id": request.headers.get("x-agent-id", request.headers.get("user-agent", "client")[:40]),
            "method": request.method,
            "path": request.url.path,
            "user_agent": request.headers.get("user-agent", ""),
            "headers": dict(request.headers),
            "query_params": dict(request.query_params),
            "body_text": body[:4096].decode("utf-8", errors="ignore"),
        }

        try:
            async with httpx.AsyncClient(timeout=self.timeout_sec) as client:
                resp = await client.post(
                    f"{self.aegis_url}/api/v1/inspect",
                    headers={"X-Aegis-Api-Key": self.api_key},
                    json=payload,
                )
            if resp.status_code == 200:
                decision = resp.json()
                verdict = decision.get("verdict")
                redirect_url = decision.get("redirect_url")
                if verdict == "trap_game" and redirect_url:
                    return RedirectResponse(url=f"{self.aegis_url}{redirect_url}", status_code=302)
                if verdict == "trap_api":
                    return JSONResponse(
                        {
                            "status": "attestation_required",
                            "session_id": decision.get("assigned_session_id"),
                            "next_endpoint": f"{self.aegis_url}{redirect_url}",
                            "message": "Complete attestation handshake to unlock SYSTEM_ACTION_CODE.",
                        },
                        status_code=200,
                    )
        except Exception:
            if not self.fail_open:
                return JSONResponse({"detail": "Security inspection unavailable"}, status_code=503)

        return await call_next(request)
