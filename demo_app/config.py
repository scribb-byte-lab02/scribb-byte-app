"""All configuration comes from environment variables (12-factor style), so the
same image runs unchanged in local, QA and prod."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass


def _csv(value: str | None) -> tuple[str, ...]:
    return tuple(part.strip() for part in (value or "").split(",") if part.strip())


def _opt(value: str | None) -> str | None:
    return value.strip() or None if value else None


@dataclass(frozen=True)
class Settings:
    app_env: str = "local"
    app_version: str = "dev"
    pod_name: str = "local"
    aws_region: str = "us-east-1"

    # ARNs of the load balancer(s) allowed to vouch for users. Every ALB in a
    # region signs with the same keys, so without this pin ANY ALB's token
    # would verify.
    trusted_alb_arns: tuple[str, ...] = ()

    cognito_user_pool_id: str | None = None
    cognito_client_id: str | None = None
    cognito_domain: str | None = None  # e.g. myapp-qa.auth.us-east-1.amazoncognito.com
    admin_group: str = "admins"
    session_cookie_name: str = "AWSELBAuthSessionCookie"
    logout_redirect_url: str | None = None

    # Local development only: pretend a user is logged in.
    dev_fake_user: str | None = None
    dev_fake_groups: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.dev_fake_user and self.app_env != "local":
            raise ValueError("DEV_FAKE_USER is only allowed when APP_ENV=local")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        env = os.environ if env is None else env
        return cls(
            app_env=env.get("APP_ENV", "local"),
            app_version=env.get("APP_VERSION", "dev"),
            pod_name=env.get("POD_NAME") or env.get("HOSTNAME") or "local",
            aws_region=env.get("AWS_REGION", "us-east-1"),
            trusted_alb_arns=_csv(env.get("TRUSTED_ALB_ARNS")),
            cognito_user_pool_id=_opt(env.get("COGNITO_USER_POOL_ID")),
            cognito_client_id=_opt(env.get("COGNITO_CLIENT_ID")),
            cognito_domain=_opt(env.get("COGNITO_DOMAIN")),
            admin_group=env.get("ADMIN_GROUP", "admins"),
            session_cookie_name=env.get("SESSION_COOKIE_NAME", "AWSELBAuthSessionCookie"),
            logout_redirect_url=_opt(env.get("LOGOUT_REDIRECT_URL")),
            dev_fake_user=_opt(env.get("DEV_FAKE_USER")),
            dev_fake_groups=_csv(env.get("DEV_FAKE_GROUPS")),
        )
