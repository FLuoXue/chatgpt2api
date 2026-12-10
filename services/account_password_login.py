"""HTTP password and TOTP login for purchased Upstream Accounts.

This adapter performs the OpenAI Platform OAuth password flow used by the
reference importer.  Credentials stay in the caller's process memory and are
never written to logs or included in raised exception text.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import struct
import time
import uuid
from typing import Any, Callable
from urllib.parse import parse_qs, urlencode, urlparse

from curl_cffi import requests

from services.openai_oauth import (
    auth_base,
    platform_auth0_client,
    platform_base,
    platform_oauth_audience,
    platform_oauth_client_id,
    platform_oauth_redirect_uri,
    sec_ch_ua,
    user_agent,
)
from services.proxy_service import proxy_settings
from utils.pkce import generate_pkce
from utils.sentinel import build_sentinel_token


class PasswordLoginError(RuntimeError):
    """A safe, user-facing login failure without upstream response bodies."""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = str(code or "login_failed")
        super().__init__(message or self.code)


def totp_code(secret: str, *, now: float | None = None) -> str:
    """Calculate a six-digit RFC 6238 TOTP value from a Base32 secret."""

    normalized = str(secret or "").replace(" ", "").replace("-", "").upper()
    normalized += "=" * ((8 - len(normalized) % 8) % 8)
    try:
        key = base64.b32decode(normalized, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise PasswordLoginError("invalid_totp_secret") from exc
    counter = int((time.time() if now is None else now) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def _json(response: Any) -> dict[str, Any]:
    try:
        data = response.json() if getattr(response, "text", "") else {}
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _continue_code(data: dict[str, Any]) -> str:
    value = str(data.get("continue_url") or "").strip()
    if not value or "code=" not in value:
        return ""
    try:
        return str((parse_qs(urlparse(value).query).get("code") or [""])[0]).strip()
    except Exception:
        return ""


def _safe_status(response: Any) -> int:
    try:
        return int(getattr(response, "status_code", 0) or 0)
    except (TypeError, ValueError):
        return 0


def authenticate(
    email: str,
    password: str,
    totp_secret: str = "",
    *,
    proxy: str = "",
    session_factory: Callable[..., Any] | None = None,
    sentinel_builder: Callable[..., tuple[str, str]] | None = None,
) -> dict[str, str]:
    """Exchange one email/password/TOTP combination for Platform OAuth tokens."""

    normalized_email = str(email or "").strip()
    normalized_password = str(password or "")
    normalized_totp = str(totp_secret or "").strip()
    if not normalized_email or not normalized_password:
        raise PasswordLoginError("missing_login")

    session_kwargs = proxy_settings.build_session_kwargs(
        proxy=proxy,
        impersonate="chrome110",
        verify=True,
    )
    factory = session_factory or requests.Session
    sentinel = sentinel_builder or build_sentinel_token
    session = factory(**session_kwargs)
    device_id = str(uuid.uuid4())
    verifier, challenge = generate_pkce()
    state = secrets.token_urlsafe(32)
    try:
        try:
            session.cookies.set("oai-did", device_id, domain=".auth.openai.com")
            session.cookies.set("oai-did", device_id, domain="auth.openai.com")
        except Exception:
            pass

        params = {
            "issuer": auth_base,
            "client_id": platform_oauth_client_id,
            "audience": platform_oauth_audience,
            "redirect_uri": platform_oauth_redirect_uri,
            "device_id": device_id,
            "screen_hint": "login_or_signup",
            "max_age": "0",
            "login_hint": normalized_email,
            "scope": "openid profile email offline_access",
            "response_type": "code",
            "response_mode": "query",
            "state": state,
            "nonce": secrets.token_urlsafe(32),
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "auth0Client": platform_auth0_client,
        }
        authorize_url = f"{auth_base}/api/accounts/authorize?{urlencode(params)}"
        try:
            response = session.get(
                authorize_url,
                headers={"user-agent": user_agent},
                allow_redirects=True,
                timeout=30,
            )
        except Exception as exc:
            raise PasswordLoginError("authorize_network_error") from exc
        if _safe_status(response) not in range(200, 400):
            raise PasswordLoginError("authorize_failed")

        login_headers = {
            "accept": "application/json",
            "accept-language": "zh-CN,zh;q=0.9",
            "content-type": "application/json",
            "origin": auth_base,
            "priority": "u=1, i",
            "user-agent": user_agent,
            "sec-ch-ua": sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
            "referer": f"{auth_base}/email-verification",
            "oai-device-id": device_id,
        }
        try:
            sentinel_value, sc_value = sentinel(session, device_id, "password_verify")
            login_headers["openai-sentinel-token"] = sentinel_value
            if sc_value:
                session.cookies.set("oai-sc", sc_value, domain=".openai.com")
        except Exception:
            # The endpoint may still accept the password request without sentinel.
            pass
        try:
            password_verify_url = f"{auth_base}/api/accounts/password/verify"
            login_response = session.post(
                password_verify_url,
                headers=login_headers,
                json={"password": normalized_password},
                timeout=30,
            )
        except Exception as exc:
            raise PasswordLoginError("password_verify_network_error") from exc
        if _safe_status(login_response) != 200:
            raise PasswordLoginError(f"password_verify_failed_{_safe_status(login_response)}")
        login_data = _json(login_response)
        auth_code = _continue_code(login_data)

        if not auth_code:
            page = login_data.get("page") if isinstance(login_data.get("page"), dict) else {}
            if str(page.get("type") or "") == "mfa_challenge":
                payload = page.get("payload") if isinstance(page.get("payload"), dict) else {}
                factor_id = str(payload.get("factor_id") or "").strip()
                if not factor_id:
                    factors = payload.get("factors")
                    if isinstance(factors, list) and factors and isinstance(factors[0], dict):
                        factor_id = str(factors[0].get("id") or "").strip()
                if not factor_id:
                    raise PasswordLoginError("mfa_challenge_no_factor_id")
                if not normalized_totp:
                    raise PasswordLoginError("mfa_challenge_requires_totp_secret")
                mfa_headers = dict(login_headers)
                try:
                    mfa_sentinel, mfa_sc = sentinel(session, device_id, "verify_mfa")
                    mfa_headers["openai-sentinel-token"] = mfa_sentinel
                    if mfa_sc:
                        session.cookies.set("oai-sc", mfa_sc, domain=".openai.com")
                except Exception:
                    pass
                mfa_headers["referer"] = f"{auth_base}/mfa-challenge/{factor_id}"
                try:
                    mfa_verify_url = f"{auth_base}/api/accounts/mfa/verify"
                    mfa_response = session.post(
                        mfa_verify_url,
                        headers=mfa_headers,
                        json={"id": factor_id, "type": "totp", "code": totp_code(normalized_totp)},
                        timeout=30,
                    )
                except Exception as exc:
                    raise PasswordLoginError("mfa_verify_network_error") from exc
                if _safe_status(mfa_response) != 200:
                    raise PasswordLoginError(f"mfa_verify_failed_{_safe_status(mfa_response)}")
                auth_code = _continue_code(_json(mfa_response))
        if not auth_code:
            raise PasswordLoginError("no_auth_code_obtained")

        token_headers = {
            "accept": "*/*",
            "accept-language": "zh-CN,zh;q=0.9",
            "auth0-client": platform_auth0_client,
            "cache-control": "no-cache",
            "content-type": "application/json",
            "origin": platform_base,
            "pragma": "no-cache",
            "priority": "u=1, i",
            "referer": f"{platform_base}/",
            "sec-ch-ua": sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-site",
            "user-agent": user_agent,
        }
        try:
            token_url = f"{auth_base}/api/accounts/oauth/token"
            token_response = session.post(
                token_url,
                headers=token_headers,
                json={
                    "client_id": platform_oauth_client_id,
                    "code_verifier": verifier,
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "redirect_uri": platform_oauth_redirect_uri,
                },
                timeout=60,
            )
        except Exception as exc:
            raise PasswordLoginError("token_exchange_network_error") from exc
        if _safe_status(token_response) != 200:
            raise PasswordLoginError(f"token_exchange_failed_{_safe_status(token_response)}")
        token_data = _json(token_response)
        access_token = str(token_data.get("access_token") or "").strip()
        if not access_token or len(access_token) > 16384:
            raise PasswordLoginError("empty_access_token")
        return {
            "access_token": access_token,
            "refresh_token": str(token_data.get("refresh_token") or "").strip(),
            "id_token": str(token_data.get("id_token") or "").strip(),
        }
    finally:
        try:
            session.close()
        except Exception:
            pass
