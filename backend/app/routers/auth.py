"""Optional password authentication for FirmwareGuard web UI, API, and WebSockets.

When AUTH_PASSWORD is empty (default for local development), all requests pass through.
When AUTH_PASSWORD is set in .env, all /api/v1/* endpoints and WebSocket terminals
require either an HttpOnly signed session cookie (fg_session) or an Authorization
Bearer / X-API-Password header matching AUTH_PASSWORD.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import deque
from typing import Mapping

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import BaseModel

from app.config import get_settings

SESSION_COOKIE_NAME = "fg_session"
SESSION_TTL_SECONDS = 86400  # 24 hours

# Sliding-window login brute-force protection (per client IP)
_LOGIN_WINDOW_SECONDS = 300
_LOGIN_MAX_FAILURES = 10
_LOGIN_MAX_TRACKED_IPS = 1024
_LOGIN_FAILURES: dict[str, deque[float]] = {}

# Server-side revocation store for logged-out session tokens: sha256(token) -> exp
_REVOKED_TOKENS: dict[str, int] = {}

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginRequest(BaseModel):
    password: str


def _const_eq(a: str, b: str) -> bool:
    """Constant-time string comparison safe for arbitrary UTF-8 (non-ASCII) inputs."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _signing_key(password: str) -> bytes:
    return hashlib.sha256(f"firmwareguard-session:{password}".encode("utf-8")).digest()


def _token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _prune_revoked_tokens(now: int | None = None) -> None:
    cutoff = int(time.time()) if now is None else now
    expired = [k for k, exp in _REVOKED_TOKENS.items() if exp < cutoff]
    for k in expired:
        _REVOKED_TOKENS.pop(k, None)


def create_session_token(password: str, expires_at: int | None = None) -> str:
    exp = expires_at if expires_at is not None else int(time.time()) + SESSION_TTL_SECONDS
    nonce = secrets.token_hex(16)
    payload = f"{exp}.{nonce}"
    sig = hmac.new(_signing_key(password), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def revoke_session_token(token: str) -> None:
    """Revoke a session token server-side until its expiry."""
    if not token or "." not in token:
        return
    parts = token.split(".")
    try:
        exp = int(parts[0])
    except ValueError:
        exp = int(time.time()) + SESSION_TTL_SECONDS
    _prune_revoked_tokens()
    _REVOKED_TOKENS[_token_digest(token)] = exp


def verify_session_token(token: str, password: str) -> bool:
    if not token or "." not in token:
        return False

    parts = token.split(".")
    if len(parts) == 3:
        exp_str, nonce, sig = parts
        if not nonce:
            return False
        payload = f"{exp_str}.{nonce}"
    elif len(parts) == 2:
        # Backward-compatible format: <exp>.<sig>
        exp_str, sig = parts
        payload = exp_str
    else:
        return False

    try:
        exp = int(exp_str)
    except ValueError:
        return False

    now = int(time.time())
    if exp < now:
        return False

    _prune_revoked_tokens(now)
    if _token_digest(token) in _REVOKED_TOKENS:
        return False

    expected = hmac.new(_signing_key(password), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return _const_eq(sig, expected)


def _check_login_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    cutoff = now - _LOGIN_WINDOW_SECONDS
    dq = _LOGIN_FAILURES.get(client_ip)
    if dq is not None:
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= _LOGIN_MAX_FAILURES:
            retry_after = max(1, int(_LOGIN_WINDOW_SECONDS - (now - dq[0])))
            raise HTTPException(
                status_code=429,
                detail="Too many failed login attempts. Please try again later.",
                headers={"Retry-After": str(retry_after)},
            )


def _record_login_failure(client_ip: str) -> None:
    now = time.monotonic()
    if client_ip not in _LOGIN_FAILURES and len(_LOGIN_FAILURES) >= _LOGIN_MAX_TRACKED_IPS:
        # Evict oldest entry to keep memory bounded
        oldest_ip = next(iter(_LOGIN_FAILURES))
        _LOGIN_FAILURES.pop(oldest_ip, None)
    dq = _LOGIN_FAILURES.setdefault(client_ip, deque())
    dq.append(now)


def _clear_login_failures(client_ip: str) -> None:
    _LOGIN_FAILURES.pop(client_ip, None)


def is_authenticated(
    cookies: Mapping[str, str],
    headers: Mapping[str, str],
    query_params: Mapping[str, str] | None = None,
    *,
    allow_query_token: bool = True,
) -> bool:
    """Return True if auth is disabled or the request carries valid credentials.

    Query-string `?token=` is accepted only when *allow_query_token* is True
    (WebSocket handshakes) and only for signed session tokens — never raw AUTH_PASSWORD.
    """
    password = get_settings().auth_password
    if not password:
        return True

    cookie_token = cookies.get(SESSION_COOKIE_NAME, "")
    if cookie_token and verify_session_token(cookie_token, password):
        return True

    auth_header = headers.get("authorization", "") or headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        candidate = auth_header[7:].strip()
        if _const_eq(candidate, password) or verify_session_token(candidate, password):
            return True

    header_pw = headers.get("x-api-password", "") or headers.get("X-API-Password", "")
    if header_pw and _const_eq(header_pw, password):
        return True

    if allow_query_token and query_params:
        qp_token = query_params.get("token", "")
        if qp_token and verify_session_token(qp_token, password):
            return True

    return False


@router.get("/status")
async def auth_status(request: Request):
    """Report whether password authentication is enabled and whether the caller is authenticated."""
    password = get_settings().auth_password
    enabled = bool(password)
    authenticated = is_authenticated(
        request.cookies, request.headers, allow_query_token=False
    )
    return {"auth_enabled": enabled, "authenticated": authenticated}


@router.post("/login")
async def login(body: LoginRequest, request: Request, response: Response):
    """Validate AUTH_PASSWORD and issue an HttpOnly session cookie."""
    password = get_settings().auth_password
    if not password:
        return {"auth_enabled": False, "authenticated": True}

    client_ip = request.client.host if request.client else "unknown"
    _check_login_rate_limit(client_ip)

    if not _const_eq(body.password, password):
        _record_login_failure(client_ip)
        raise HTTPException(status_code=401, detail="Invalid password")

    _clear_login_failures(client_ip)
    token = create_session_token(password)
    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )
    return {"auth_enabled": True, "authenticated": True}


@router.post("/logout")
async def logout(request: Request, response: Response):
    """Revoke the active session token server-side and clear the cookie."""
    cookie_token = request.cookies.get(SESSION_COOKIE_NAME, "")
    if cookie_token:
        revoke_session_token(cookie_token)

    auth_header = request.headers.get("authorization", "") or request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        bearer = auth_header[7:].strip()
        if "." in bearer:
            revoke_session_token(bearer)

    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"authenticated": False}
