"""Who is the user? Verifies the identity headers an ALB adds after a Cognito login.

After a successful login the ALB forwards every request with:

  x-amzn-oidc-data         JWT signed by the ALB (ES256). Payload = user claims
                           from Cognito's userinfo endpoint (sub, email, username...).
  x-amzn-oidc-accesstoken  The Cognito access token - a JWT signed by Cognito.
                           The only place the user's `cognito:groups` appear.
  x-amzn-oidc-identity     The user's sub in plain text. Unsigned: never trust it.

Anything that can reach the pod directly can send these headers too, so we check:
  1. x-amzn-oidc-data's signature, using the ALB's regional public key (looked up by `kid`)
  2. its `signer` is OUR load balancer - all ALBs in a region share signing keys
  3. its expiry - for ALB tokens `exp` lives in the JWT *header*, not the payload
  4. the access token's signature against the user pool's JWKS, plus issuer,
     token_use and client_id
  5. both tokens describe the same user (same `sub`)
"""

from __future__ import annotations

import re
import threading
import time
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

import jwt

from .config import Settings

_KID_RE = re.compile(r"^[A-Za-z0-9-]{1,128}$")


class AuthError(Exception):
    """A token was present but failed verification."""


@dataclass(frozen=True)
class User:
    sub: str
    email: str | None
    username: str | None
    groups: tuple[str, ...]
    claims: dict[str, Any]
    source: str  # "alb" or "dev"


@dataclass(frozen=True)
class AuthResult:
    user: User | None = None
    # Human-readable notes about anything that was rejected or misconfigured.
    # Shown on the page - this is a learning lab, not a hardened product.
    problems: tuple[str, ...] = field(default_factory=tuple)


# --- ALB-signed user claims ---------------------------------------------------

KeyFetcher = Callable[[str], str]


class AlbPublicKeys:
    """Fetches (and caches) ALB signing keys: https://public-keys.auth.elb.<region>.amazonaws.com/<kid>"""

    def __init__(self, region: str, timeout: float = 3.0) -> None:
        self._base = f"https://public-keys.auth.elb.{region}.amazonaws.com/"
        self._timeout = timeout
        self._cache: dict[str, str] = {}
        self._lock = threading.Lock()

    def __call__(self, kid: str) -> str:
        if not _KID_RE.match(kid):
            raise AuthError("malformed key id")
        with self._lock:
            if kid in self._cache:
                return self._cache[kid]
        try:
            with urllib.request.urlopen(self._base + kid, timeout=self._timeout) as resp:
                pem = resp.read().decode()
        except OSError as exc:
            raise AuthError(f"could not fetch ALB public key {kid}: {exc}") from exc
        with self._lock:
            self._cache[kid] = pem
        return pem


def verify_alb_token(
    token: str,
    *,
    fetch_key: KeyFetcher,
    trusted_signers: tuple[str, ...],
    leeway: int = 60,
    now: float | None = None,
) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise AuthError(f"not a valid JWT: {exc}") from exc

    if header.get("alg") != "ES256":
        raise AuthError(f"unexpected algorithm {header.get('alg')!r}")

    signer = header.get("signer")
    if trusted_signers and signer not in trusted_signers:
        raise AuthError(f"signed by {signer!r}, which is not in TRUSTED_ALB_ARNS")

    kid = header.get("kid")
    if not isinstance(kid, str) or not _KID_RE.match(kid):
        raise AuthError("missing or malformed kid")

    try:
        claims = jwt.decode(token, fetch_key(kid), algorithms=["ES256"], leeway=leeway)
    except jwt.PyJWTError as exc:
        raise AuthError(f"signature or claims invalid: {exc}") from exc

    try:
        exp = float(header["exp"])
    except (KeyError, TypeError, ValueError) as exc:
        raise AuthError("no usable exp in the token header") from exc
    if (now if now is not None else time.time()) > exp + leeway:
        raise AuthError("token expired")

    if not claims.get("sub"):
        raise AuthError("no sub claim")
    return claims


# --- Cognito access token (for groups) ------------------------------------------


class SigningKeySource(Protocol):
    def get_signing_key_from_jwt(self, token: str) -> Any: ...


class CognitoAccessTokens:
    def __init__(
        self,
        region: str,
        user_pool_id: str,
        client_id: str | None,
        jwks_client: SigningKeySource | None = None,
    ) -> None:
        self.issuer = f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}"
        self.client_id = client_id
        self._jwks = jwks_client or jwt.PyJWKClient(
            f"{self.issuer}/.well-known/jwks.json", cache_keys=True, lifespan=3600, timeout=3
        )

    def verify(self, token: str, leeway: int = 60) -> dict[str, Any]:
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                issuer=self.issuer,
                leeway=leeway,
                options={"require": ["exp", "iss", "sub", "token_use"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthError(f"access token invalid: {exc}") from exc
        if claims["token_use"] != "access":
            raise AuthError(f"expected an access token, got token_use={claims['token_use']!r}")
        if self.client_id and claims.get("client_id") != self.client_id:
            raise AuthError("access token was issued to a different app client")
        return claims


# --- Putting it together ---------------------------------------------------------


def authenticate(
    headers: Mapping[str, str],
    settings: Settings,
    alb_keys: KeyFetcher,
    cognito: CognitoAccessTokens | None,
) -> AuthResult:
    if settings.dev_fake_user:
        user = User(
            sub="dev-user",
            email=settings.dev_fake_user,
            username=settings.dev_fake_user.split("@")[0],
            groups=settings.dev_fake_groups,
            claims={"sub": "dev-user", "email": settings.dev_fake_user},
            source="dev",
        )
        return AuthResult(user, ("DEV_FAKE_USER is set: no real authentication is happening.",))

    data = headers.get("x-amzn-oidc-data")
    if not data:
        return AuthResult()

    problems: list[str] = []
    if not settings.trusted_alb_arns:
        problems.append(
            "TRUSTED_ALB_ARNS is not set, so a token signed by ANY load balancer in this "
            "region would be accepted. Set it to your ALB's ARN."
        )

    try:
        claims = verify_alb_token(
            data, fetch_key=alb_keys, trusted_signers=settings.trusted_alb_arns
        )
    except AuthError as exc:
        return AuthResult(None, (*problems, f"Rejected x-amzn-oidc-data: {exc}"))

    groups: tuple[str, ...] = ()
    access_token = headers.get("x-amzn-oidc-accesstoken")
    if cognito is None:
        problems.append("COGNITO_USER_POOL_ID is not set, so group membership can't be read.")
    elif not access_token:
        problems.append("No x-amzn-oidc-accesstoken header, so group membership can't be read.")
    else:
        try:
            access = cognito.verify(access_token)
            if access["sub"] != claims["sub"]:
                raise AuthError("access token belongs to a different user")
            groups = tuple(access.get("cognito:groups", []))
        except AuthError as exc:
            problems.append(f"Ignored access token: {exc}")

    user = User(
        sub=claims["sub"],
        email=claims.get("email"),
        username=claims.get("username") or claims.get("cognito:username"),
        groups=groups,
        claims=claims,
        source="alb",
    )
    return AuthResult(user, tuple(problems))
