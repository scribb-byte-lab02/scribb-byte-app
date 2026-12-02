"""Tests build tokens shaped like the real ones: ALB tokens are ES256-signed,
base64url *with padding*, and carry `exp` and `signer` in the JWT header."""

from __future__ import annotations

import base64
import json
import time
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi.testclient import TestClient

from demo_app.auth import AuthError, CognitoAccessTokens, verify_alb_token
from demo_app.config import Settings
from demo_app.main import create_app

REGION = "us-east-1"
POOL_ID = "us-east-1_TESTPOOL"
CLIENT_ID = "testclient"
ALB_ARN = "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/demo/abc123"
KID = "11111111-2222-3333-4444-555555555555"

ALB_KEY = ec.generate_private_key(ec.SECP256R1())
ALB_PUBLIC_PEM = ALB_KEY.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode()
COGNITO_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()  # keeps '=' padding, like the ALB


def alb_token(claims: dict, *, signer: str = ALB_ARN, exp: float | None = None, key=ALB_KEY) -> str:
    header = {
        "alg": "ES256",
        "kid": KID,
        "signer": signer,
        "iss": f"https://cognito-idp.{REGION}.amazonaws.com/{POOL_ID}",
        "client": CLIENT_ID,
        "exp": int(exp if exp is not None else time.time() + 300),
    }
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def access_token(sub: str, groups: list[str], **overrides) -> str:
    claims = {
        "sub": sub,
        "iss": f"https://cognito-idp.{REGION}.amazonaws.com/{POOL_ID}",
        "token_use": "access",
        "client_id": CLIENT_ID,
        "exp": int(time.time()) + 300,
        "cognito:groups": groups,
        **overrides,
    }
    return jwt.encode(claims, COGNITO_KEY, algorithm="RS256", headers={"kid": "k1"})


class FakeJwks:
    def get_signing_key_from_jwt(self, token: str):
        return SimpleNamespace(key=COGNITO_KEY.public_key())


def fetch_key(kid: str) -> str:
    assert kid == KID
    return ALB_PUBLIC_PEM


def client(**settings) -> TestClient:
    defaults = dict(app_env="qa", trusted_alb_arns=(ALB_ARN,), cognito_user_pool_id=POOL_ID,
                    cognito_client_id=CLIENT_ID, cognito_domain="demo-qa.auth.us-east-1.amazoncognito.com")
    s = Settings(**{**defaults, **settings})
    cognito = CognitoAccessTokens(REGION, POOL_ID, CLIENT_ID, jwks_client=FakeJwks()) if s.cognito_user_pool_id else None
    return TestClient(create_app(s, alb_keys=fetch_key, cognito=cognito))


def login_headers(sub="user-1", email="ann@example.com", groups=(), **alb_kwargs) -> dict[str, str]:
    return {
        "x-amzn-oidc-data": alb_token({"sub": sub, "email": email, "username": "ann"}, **alb_kwargs),
        "x-amzn-oidc-accesstoken": access_token(sub, list(groups)),
        "x-amzn-oidc-identity": sub,
    }


# --- verify_alb_token -----------------------------------------------------------

def test_valid_padded_alb_token_verifies():
    claims = verify_alb_token(alb_token({"sub": "u"}), fetch_key=fetch_key, trusted_signers=(ALB_ARN,))
    assert claims["sub"] == "u"


def test_other_alb_is_rejected():
    token = alb_token({"sub": "u"}, signer=ALB_ARN.replace("abc123", "attacker"))
    with pytest.raises(AuthError, match="not in TRUSTED_ALB_ARNS"):
        verify_alb_token(token, fetch_key=fetch_key, trusted_signers=(ALB_ARN,))


def test_expired_header_exp_is_rejected():
    token = alb_token({"sub": "u"}, exp=time.time() - 3600)
    with pytest.raises(AuthError, match="expired"):
        verify_alb_token(token, fetch_key=fetch_key, trusted_signers=(ALB_ARN,))


def test_tampered_payload_is_rejected():
    h, _, s = alb_token({"sub": "u"}).split(".")
    forged = f"{h}.{b64(json.dumps({'sub': 'admin'}).encode())}.{s}"
    with pytest.raises(AuthError, match="signature"):
        verify_alb_token(forged, fetch_key=fetch_key, trusted_signers=(ALB_ARN,))


def test_token_signed_by_wrong_key_is_rejected():
    token = alb_token({"sub": "u"}, key=ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(AuthError):
        verify_alb_token(token, fetch_key=fetch_key, trusted_signers=(ALB_ARN,))


# --- HTTP endpoints ------------------------------------------------------------------

def test_healthz():
    assert client().get("/healthz").json() == {"status": "ok"}


def test_anonymous_home():
    r = client().get("/")
    assert r.status_code == 200 and "Not signed in" in r.text


def test_logged_in_user_and_groups():
    body = client().get("/api/me", headers=login_headers(groups=["admins"])).json()
    assert body["user"]["email"] == "ann@example.com"
    assert body["user"]["groups"] == ["admins"]
    assert body["problems"] == []


def test_forged_identity_header_alone_is_ignored():
    body = client().get("/api/me", headers={"x-amzn-oidc-identity": "user-1"}).json()
    assert body["user"] is None


def test_access_token_for_other_user_gives_no_groups():
    headers = login_headers(groups=["admins"])
    headers["x-amzn-oidc-accesstoken"] = access_token("someone-else", ["admins"])
    body = client().get("/api/me", headers=headers).json()
    assert body["user"]["groups"] == []
    assert any("different user" in p for p in body["problems"])


def test_access_token_for_other_client_gives_no_groups():
    headers = login_headers(groups=["admins"])
    headers["x-amzn-oidc-accesstoken"] = access_token("user-1", ["admins"], client_id="other")
    assert client().get("/api/me", headers=headers).json()["user"]["groups"] == []


def test_missing_alb_pin_is_reported():
    body = client(trusted_alb_arns=()).get("/api/me", headers=login_headers()).json()
    assert body["user"] is not None
    assert any("TRUSTED_ALB_ARNS" in p for p in body["problems"])


@pytest.mark.parametrize("groups, status", [(None, 401), ([], 403), (["admins"], 200)])
def test_admin_page(groups, status):
    headers = login_headers(groups=groups) if groups is not None else {}
    assert client().get("/admin", headers=headers).status_code == status


def test_logout_clears_alb_cookies_and_redirects_to_cognito():
    r = client().get("/logout", headers={"host": "app.example.com"}, follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"].startswith("https://demo-qa.auth.us-east-1.amazoncognito.com/logout?")
    assert "logout_uri=https%3A%2F%2Fapp.example.com%2Flogged-out" in r.headers["location"]
    cookies = r.headers.get_list("set-cookie")
    assert sum("AWSELBAuthSessionCookie-" in c for c in cookies) == 4


def test_html_is_escaped():
    headers = login_headers(email="<script>alert(1)</script>")
    assert "<script>alert(1)" not in client().get("/", headers=headers).text


# --- configuration ------------------------------------------------------------------

def test_dev_fake_user_only_allowed_locally():
    with pytest.raises(ValueError):
        Settings(app_env="prod", dev_fake_user="x@example.com")


def test_dev_fake_user_locally():
    body = client(app_env="local", dev_fake_user="dev@example.com", dev_fake_groups=("admins",)).get("/api/me").json()
    assert body["user"]["email"] == "dev@example.com" and body["user"]["groups"] == ["admins"]


def test_settings_from_env():
    s = Settings.from_env({"APP_ENV": "prod", "TRUSTED_ALB_ARNS": " a , b ", "COGNITO_DOMAIN": ""})
    assert s.app_env == "prod" and s.trusted_alb_arns == ("a", "b") and s.cognito_domain is None
