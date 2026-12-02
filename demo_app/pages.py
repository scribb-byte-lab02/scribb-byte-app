"""Tiny HTML rendering. Everything user-controlled goes through esc()."""

from __future__ import annotations

from html import escape
from typing import Any

from .auth import AuthResult
from .config import Settings

ENV_COLORS = {"local": "#6b7280", "qa": "#b45309", "prod": "#047857"}

SHOWN_REQUEST_HEADERS = (
    "host",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-amzn-trace-id",
)


def esc(value: Any) -> str:
    return escape(str(value), quote=True)


def layout(settings: Settings, title: str, body: str) -> str:
    color = ENV_COLORS.get(settings.app_env, "#7c3aed")
    return f"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} · demo-app ({esc(settings.app_env)})</title>
<style>
  :root {{ color-scheme: light dark; --env: {color}; }}
  body {{ font: 15px/1.5 system-ui, sans-serif; max-width: 52rem; margin: 0 auto; padding: 1.5rem 1rem; }}
  header {{ display: flex; flex-wrap: wrap; gap: .75rem; align-items: center; margin-bottom: 1.5rem; }}
  .env {{ background: var(--env); color: #fff; padding: .15rem .6rem; border-radius: 999px; font-weight: 600; text-transform: uppercase; }}
  .meta {{ opacity: .7; font-size: .9em; }}
  nav a {{ margin-right: 1rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: .5rem 0 1.5rem; }}
  th, td {{ text-align: left; padding: .35rem .5rem; border-bottom: 1px solid #8884; vertical-align: top; }}
  td {{ word-break: break-all; font-family: ui-monospace, monospace; font-size: .9em; }}
  .warn {{ border-left: 4px solid #d97706; background: #d9770618; padding: .5rem .75rem; margin: .5rem 0; }}
  .ok {{ border-left: 4px solid #059669; background: #05966918; padding: .5rem .75rem; margin: .5rem 0; }}
</style></head>
<body>
<header>
  <span class="env">{esc(settings.app_env)}</span>
  <strong>demo-app</strong>
  <span class="meta">version {esc(settings.app_version)} · pod {esc(settings.pod_name)}</span>
</header>
<nav><a href="/">Home</a><a href="/admin">Admin</a><a href="/api/me">/api/me</a><a href="/logout">Log out</a></nav>
<h1>{esc(title)}</h1>
{body}
</body></html>"""


def _rows(items: dict[str, Any]) -> str:
    return "".join(f"<tr><th>{esc(k)}</th><td>{esc(v)}</td></tr>" for k, v in items.items())


def _problems(result: AuthResult) -> str:
    return "".join(f'<div class="warn">{esc(p)}</div>' for p in result.problems)


def home(settings: Settings, result: AuthResult, headers: dict[str, str]) -> str:
    if result.user:
        u = result.user
        who = f"""
<div class="ok">Signed in as <strong>{esc(u.email or u.username or u.sub)}</strong>
 (verified via {"the load balancer" if u.source == "alb" else "dev mode"}).</div>
<h2>You</h2>
<table>{_rows({"sub": u.sub, "username": u.username or "-", "email": u.email or "-",
               "groups": ", ".join(u.groups) or "(none)"})}</table>
<h2>All verified claims</h2>
<table>{_rows(u.claims)}</table>"""
    else:
        who = """
<p><strong>Not signed in.</strong> No valid <code>x-amzn-oidc-data</code> header reached the app.
That's expected if Cognito login isn't turned on for this route yet, or if you're
running locally.</p>"""

    request_info = {name: headers.get(name, "-") for name in SHOWN_REQUEST_HEADERS}
    request_info["ALB identity headers"] = (
        "present" if "x-amzn-oidc-data" in headers else "absent"
    )
    return layout(
        settings,
        "Hello",
        f"""{_problems(result)}{who}
<h2>This request</h2>
<table>{_rows(request_info)}</table>""",
    )


def admin(settings: Settings, result: AuthResult) -> str:
    return layout(
        settings,
        "Admin",
        f"""{_problems(result)}
<div class="ok">You're in the <strong>{esc(settings.admin_group)}</strong> group, so you can see this page.</div>
<p>Group membership comes from the <code>cognito:groups</code> claim in the Cognito access token,
verified against the user pool's public keys.</p>""",
    )


def denied(settings: Settings, result: AuthResult, signed_in: bool) -> str:
    if signed_in:
        msg = (f"You're signed in, but not a member of the "
               f"<strong>{esc(settings.admin_group)}</strong> group.")
    else:
        msg = "You need to sign in to see this page."
    return layout(settings, "Not allowed", f"{_problems(result)}<p>{msg}</p>")


def logged_out(settings: Settings) -> str:
    return layout(settings, "Logged out", '<p>You have been logged out. <a href="/">Sign in again</a>.</p>')
