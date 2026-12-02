"""demo-app: shows which environment/version/pod served the request and who the
logged-in user is, based on the identity headers an AWS ALB adds after Cognito login.

Run with:  uvicorn --factory demo_app.main:create_app --port 8080
"""

from __future__ import annotations

import logging
from dataclasses import asdict
from urllib.parse import urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from . import pages
from .auth import AlbPublicKeys, AuthResult, CognitoAccessTokens, KeyFetcher, authenticate
from .config import Settings

log = logging.getLogger("demo_app")

ALB_COOKIE_SHARDS = 4  # the ALB splits its session cookie into up to 4 shards (-0 .. -3)


def create_app(
    settings: Settings | None = None,
    alb_keys: KeyFetcher | None = None,
    cognito: CognitoAccessTokens | None = None,
) -> FastAPI:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s:     %(name)s: %(message)s")
    settings = settings or Settings.from_env()
    alb_keys = alb_keys or AlbPublicKeys(settings.aws_region)
    if cognito is None and settings.cognito_user_pool_id:
        cognito = CognitoAccessTokens(
            settings.aws_region, settings.cognito_user_pool_id, settings.cognito_client_id
        )

    app = FastAPI(title="demo-app", docs_url=None, redoc_url=None, openapi_url=None)
    log.info("starting demo-app env=%s version=%s", settings.app_env, settings.app_version)

    def auth(request: Request) -> AuthResult:
        result = authenticate(request.headers, settings, alb_keys, cognito)
        for problem in result.problems:
            log.warning("auth: %s", problem)
        return result

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        # For Kubernetes probes and the ALB health check. Health checks don't go
        # through ALB authentication, and this endpoint needs none.
        return {"status": "ok"}

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request) -> str:
        return pages.home(settings, auth(request), dict(request.headers))

    @app.get("/api/me")
    def me(request: Request) -> JSONResponse:
        result = auth(request)
        return JSONResponse(
            {
                "env": settings.app_env,
                "version": settings.app_version,
                "pod": settings.pod_name,
                "user": asdict(result.user) if result.user else None,
                "problems": list(result.problems),
            }
        )

    @app.get("/admin", response_class=HTMLResponse)
    def admin(request: Request) -> HTMLResponse:
        result = auth(request)
        if result.user is None:
            return HTMLResponse(pages.denied(settings, result, signed_in=False), status_code=401)
        if settings.admin_group not in result.user.groups:
            return HTMLResponse(pages.denied(settings, result, signed_in=True), status_code=403)
        return HTMLResponse(pages.admin(settings, result))

    @app.get("/logout")
    def logout(request: Request) -> RedirectResponse:
        # 1. Expire the ALB session cookie (all shards) so the ALB forgets the session.
        # 2. Send the browser to Cognito's /logout so Cognito forgets it too, then
        #    back to /logged-out - which must NOT require authentication on the ALB,
        #    or the user would be sent straight back to the login page.
        landing = settings.logout_redirect_url or f"https://{request.headers.get('host', '')}/logged-out"
        if settings.cognito_domain and settings.cognito_client_id:
            query = urlencode({"client_id": settings.cognito_client_id, "logout_uri": landing})
            target = f"https://{settings.cognito_domain}/logout?{query}"
        else:
            target = "/logged-out"

        response = RedirectResponse(target, status_code=302)
        for shard in range(ALB_COOKIE_SHARDS):
            response.delete_cookie(
                f"{settings.session_cookie_name}-{shard}", path="/", secure=True, httponly=True
            )
        return response

    @app.get("/logged-out", response_class=HTMLResponse)
    def logged_out() -> str:
        return pages.logged_out(settings)

    return app
