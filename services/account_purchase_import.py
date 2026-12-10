"""Text batch import for purchased Upstream Accounts.

Parsing and row-level login orchestration live here.  Account ownership,
credential persistence, compare-and-swap writes, and quota synchronization stay
in ``AccountService``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any

from services.account_processing import account_processing_slot, account_processing_worker_count
from services.account_service import account_service
from services.proxy_management_service import normalize_proxy_node_url
from utils.diagnostics import sanitize_diagnostic_text


MAX_TEXT_BYTES = 1024 * 1024
MAX_ACCOUNTS = 100
_EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
_BASE32_RE = re.compile(r"^[A-Z2-7]+=*$")
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
_SEPARATOR_RE = re.compile(r"-{3,}")


@dataclass(frozen=True)
class PurchaseAccountRecord:
    line: int
    email: str
    password: str
    totp_secret: str
    access_token: str = ""
    refresh_token: str = ""
    mail_url: str = ""
    token_state: str = ""

    def payload(self, *, proxy: str = "", group_id: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "email": self.email,
            "password": self.password,
            "totp_secret": self.totp_secret,
            "source_type": "purchase",
            "status": "正常",
        }
        if self.access_token:
            payload["access_token"] = self.access_token
        if self.refresh_token:
            payload["refresh_token"] = self.refresh_token
        if proxy:
            payload["proxy"] = proxy
        if group_id is not None:
            payload["group_id"] = group_id
        return payload


def mask_email(email: object) -> str:
    value = str(email or "").strip()
    if "@" not in value:
        return value[:2] + "***" if value else ""
    local, domain = value.rsplit("@", 1)
    return (local[:2] if len(local) > 2 else "*") + "***@" + domain


def _split_line(line: str) -> list[str]:
    fields: list[str] = []
    start = 0
    for match in _SEPARATOR_RE.finditer(line):
        if len(fields) >= 3:
            break
        fields.append(line[start : match.start()].strip())
        start = match.end()
    fields.append(line[start:].strip())
    return fields


def _jwt_claims(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) != 3 or len(parts[1]) > 65536:
            return {}
        payload = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        value = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
        return value if isinstance(value, dict) else {}
    except Exception:
        return {}


def access_token_state(token: str, *, now: float | None = None) -> str:
    value = str(token or "").strip()
    if len(value) > 8192 or not _JWT_RE.fullmatch(value):
        return "invalid"
    claims = _jwt_claims(value)
    if not claims:
        return "invalid"
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        return "unknown"
    timestamp = time.time() if now is None else now
    if exp <= timestamp + 120:
        return "expired"
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and nbf > timestamp + 60:
        return "not_yet_valid"
    return "unexpired_unverified"


def _token_identity_email(token: str) -> str:
    claims = _jwt_claims(token)
    profile = claims.get("https://api.openai.com/profile")
    profile = profile if isinstance(profile, dict) else {}
    return str(profile.get("email") or claims.get("email") or "").strip().lower()


def _validate_safe_url(value: str) -> str:
    from urllib.parse import urlparse

    raw = str(value or "").strip()
    if len(raw) > 8192:
        raise ValueError("邮箱链接过长")
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("邮箱链接格式不正确")
    return raw


def _classify_extra(value: str) -> dict[str, str]:
    raw = str(value or "").strip()
    if not raw:
        return {}
    if raw.lower().startswith(("http://", "https://")):
        match = _SEPARATOR_RE.search(raw)
        if match:
            mail_url = _validate_safe_url(raw[: match.start()].strip())
            refresh_token = raw[match.end() :].strip()
            if len(refresh_token) > 8192 or re.search(r"[\r\n\0\s]", refresh_token):
                raise ValueError("Refresh Token 格式不正确")
            return {"mail_url": mail_url, "refresh_token": refresh_token}
        return {"mail_url": _validate_safe_url(raw)}
    token = re.sub(r"^Bearer\s+", "", raw, flags=re.IGNORECASE).strip()
    match = _SEPARATOR_RE.search(token)
    if match:
        first = token[: match.start()].strip()
        second = token[match.end() :].strip()
        if first.lower().startswith(("http://", "https://")):
            raise ValueError("第五字段不能是邮箱链接")
        if second.lower().startswith(("http://", "https://")):
            _validate_safe_url(second)
            refresh_token = ""
            mail_url = second
        else:
            refresh_token = second
            mail_url = ""
        if len(refresh_token) > 8192 or re.search(r"[\r\n\0\s]", refresh_token):
            raise ValueError("Refresh Token 格式不正确")
        state = access_token_state(first)
        if state == "invalid":
            raise ValueError("Access Token 格式不正确")
        return {
            "access_token": first,
            "refresh_token": refresh_token,
            "mail_url": mail_url,
            "token_state": state,
        }
    state = access_token_state(token)
    if state == "invalid":
        raise ValueError("第四字段只能是邮箱链接或 Access Token")
    return {"access_token": token, "token_state": state}


def parse_purchase_text(text: object) -> tuple[list[PurchaseAccountRecord], list[dict[str, Any]], int]:
    raw = str(text or "")
    if len(raw.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("账号文本超过 1 MiB")
    records: list[PurchaseAccountRecord] = []
    errors: list[dict[str, Any]] = []
    duplicates = 0
    seen: set[str] = set()
    for number, source_line in enumerate(raw.replace("\ufeff", "").splitlines(), start=1):
        line = source_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        fields = _split_line(line)
        if len(fields) < 2 or len(fields) > 4:
            errors.append({"line": number, "email": "", "reason": "应为邮箱----密码----2FA密钥[----链接/Token][----RefreshToken]"})
            continue
        email = fields[0].strip().lower()
        password = fields[1]
        totp_secret = re.sub(r"[\s-]", "", fields[2] if len(fields) >= 3 else "").upper()
        if len(email) > 254 or not _EMAIL_RE.fullmatch(email):
            errors.append({"line": number, "email": mask_email(email), "reason": "邮箱格式不正确"})
            continue
        if not password or len(password) > 512 or re.search(r"[\r\n\0]", password):
            errors.append({"line": number, "email": mask_email(email), "reason": "密码为空或过长"})
            continue
        if totp_secret and (not _BASE32_RE.fullmatch(totp_secret) or len(totp_secret.rstrip("=")) < 16):
            errors.append({"line": number, "email": mask_email(email), "reason": "2FA 密钥不是有效 Base32"})
            continue
        try:
            extra = _classify_extra(fields[3]) if len(fields) == 4 else {}
        except ValueError as exc:
            errors.append({"line": number, "email": mask_email(email), "reason": str(exc)})
            continue
        if email in seen:
            duplicates += 1
            errors.append({"line": number, "email": mask_email(email), "reason": "重复邮箱，已忽略"})
            continue
        seen.add(email)
        records.append(PurchaseAccountRecord(
            line=number,
            email=email,
            password=password,
            totp_secret=totp_secret,
            access_token=str(extra.get("access_token") or ""),
            refresh_token=str(extra.get("refresh_token") or ""),
            mail_url=str(extra.get("mail_url") or ""),
            token_state=str(extra.get("token_state") or ""),
        ))
        if len(records) > MAX_ACCOUNTS:
            raise ValueError("单次最多导入 100 个账号，请分批执行")
    return records, errors, duplicates


def preview_purchase_text(text: object) -> dict[str, Any]:
    records, errors, duplicates = parse_purchase_text(text)
    existing_emails = {
        str(account.get("email") or "").strip().lower()
        for account in account_service.list_accounts()
        if str(account.get("email") or "").strip()
    }
    rows = [
        {
            "line": record.line,
            "email": mask_email(record.email),
            "has_2fa": bool(record.totp_secret),
            "format": "access_token" if record.access_token else "password",
            "token_state": record.token_state,
            "existing": record.email in existing_emails,
            "status": "valid",
            "status_label": "更新已有账号" if record.email in existing_emails else "待导入",
        }
        for record in records
    ]
    for error in errors:
        rows.append({
            "line": error["line"],
            "email": error.get("email", ""),
            "has_2fa": False,
            "format": "invalid",
            "token_state": "",
            "existing": False,
            "status": "invalid",
            "status_label": error["reason"],
        })
    rows.sort(key=lambda item: item["line"])
    return {
        "valid": len(records),
        "invalid": len(errors),
        "duplicates": duplicates,
        "existing": sum(1 for item in rows if item["existing"]),
        "rows": rows,
    }


def _clean_error(exc: BaseException, *, email: str, password: str, totp_secret: str, tokens: tuple[str, ...] = ()) -> str:
    code = str(getattr(exc, "code", "") or "").strip()
    if code:
        return code[:120]
    return sanitize_diagnostic_text(
        str(exc) or type(exc).__name__,
        sensitive_values=(email, password, totp_secret, *tokens),
        limit=500,
    ) or "账号登录失败"


class PurchaseImportService:
    """Run bounded row-level login and save work for one purchase text batch."""

    def start(
        self,
        text: str,
        *,
        skip_invalid: bool,
        target_group_id: str | None,
        proxy: str,
        progress_id: str,
        start_at: str = "",
    ) -> None:
        started_at = str(start_at or "")
        if started_at:
            try:
                if time.monotonic() - float(started_at) > 60 * 60:
                    return
            except (TypeError, ValueError):
                pass
        records, errors, _duplicates = parse_purchase_text(text)
        if errors and not skip_invalid:
            raise ValueError("账号文本存在格式错误，请先预览并修正")
        if not records:
            raise ValueError("没有可导入的有效账号")
        try:
            self._run(
                records,
                errors,
                target_group_id=target_group_id,
                proxy=proxy,
                progress_id=progress_id,
            )
        except Exception:
            account_service.finish_refresh_progress(
                progress_id,
                error="购买账号导入失败",
            )
            raise

    def _run(
        self,
        records: list[PurchaseAccountRecord],
        errors: list[dict[str, Any]],
        *,
        target_group_id: str | None,
        proxy: str,
        progress_id: str,
    ) -> None:
        normalized_proxy = ""
        if str(proxy or "").strip():
            normalized_proxy = normalize_proxy_node_url(proxy)
        total = len(records) + len(errors)
        processed_errors = 0
        for error in errors:
            account_service.update_refresh_progress(
                progress_id,
                "",
                None,
                account_id=f"purchase-line-{error['line']}",
                account_label=str(error.get("email") or f"第 {error['line']} 行"),
                action="import_purchase_account",
                event_status="skipped",
                event_message=str(error.get("reason") or "格式错误，已跳过"),
            )
            processed_errors += 1
        account_service.update_refresh_progress_stage(progress_id, "read_credentials", "正在登录账号")

        def operate(record: PurchaseAccountRecord) -> dict[str, Any]:
            tokens: tuple[str, ...] = ()
            id_token = ""
            try:
                access_token = record.access_token
                refresh_token = record.refresh_token
                relogin_required = not access_token or record.token_state == "expired"
                if relogin_required:
                    from services.account_password_login import authenticate

                    with account_processing_slot():
                        token_data = authenticate(
                            record.email,
                            record.password,
                            record.totp_secret,
                            proxy=normalized_proxy,
                        )
                    access_token = str(token_data.get("access_token") or "").strip()
                    refresh_token = str(token_data.get("refresh_token") or "").strip()
                    id_token = str(token_data.get("id_token") or "").strip()
                    tokens = (access_token, refresh_token, id_token)
                    identity = _token_identity_email(access_token)
                    if identity and identity != record.email:
                        raise ValueError("登录令牌邮箱与导入邮箱不一致")
                payload = {
                    **record.payload(proxy=normalized_proxy, group_id=target_group_id),
                    "access_token": access_token,
                }
                if refresh_token:
                    payload["refresh_token"] = refresh_token
                if relogin_required:
                    payload["id_token"] = id_token
                result = account_service.import_purchase_account(payload)
                account = result.get("account") or {}
                token = str(account.get("access_token") or access_token)
                created = bool(result.get("created"))
                return {
                    "status": "saved",
                    "account": account,
                    "token": token,
                    "message": "账号已保存" if result.get("created") else "已有账号凭据已更新",
                    "account_id": str(account.get("management_id") or ""),
                    "created": created,
                }
            except Exception as exc:
                safe = _clean_error(
                    exc,
                    email=record.email,
                    password=record.password,
                    totp_secret=record.totp_secret,
                    tokens=tokens,
                )
                return {
                    "status": "failed",
                    "account": None,
                    "token": "",
                    "message": safe,
                    "account_id": "purchase-" + hashlib.sha256(record.email.encode("utf-8")).hexdigest()[:24],
                    "created": False,
                }

        saved: list[dict[str, Any]] = []
        failed_events: list[dict[str, Any]] = []
        completed_records = 0
        max_workers = account_processing_worker_count(len(records))
        executor = ThreadPoolExecutor(max_workers=max_workers) if max_workers else None
        try:
            futures = {executor.submit(operate, record): record for record in records} if executor else {}
            for future in as_completed(futures):
                record = futures[future]
                outcome = future.result()
                completed_records += 1
                account = outcome.get("account") or {}
                event_status = "success" if outcome["status"] == "saved" else "failed"
                account_service.update_refresh_progress_stage(
                    progress_id,
                    "read_credentials",
                    f"正在登录账号 {processed_errors + completed_records} / {total}",
                )
                account_service.update_refresh_progress(
                    progress_id,
                    str(outcome.get("token") or ""),
                    account or None,
                    account_id=str(outcome.get("account_id") or ""),
                    account_label=mask_email(record.email),
                    action="import_purchase_account",
                    event_status=event_status,
                    event_message=str(outcome.get("message") or ""),
                )
                if outcome["status"] != "saved":
                    failed_events.append({
                        "account_id": str(outcome.get("account_id") or ""),
                        "account_label": mask_email(record.email),
                        "action": "import_purchase_account",
                        "status": "failed",
                        "message": str(outcome.get("message") or "账号登录或保存失败"),
                    })
                if outcome["status"] == "saved":
                    saved.append(outcome)
        finally:
            if executor:
                executor.shutdown(wait=True, cancel_futures=True)

        account_service.update_refresh_progress_stage(progress_id, "sync_accounts", "同步账号与额度")
        tokens = [str(item.get("token") or "") for item in saved if item.get("token")]
        sync_result = (
            account_service.sync_accounts_and_quota(tokens)
            if tokens
            else {"synced": 0, "errors": []}
        )
        saved_ids = {
            str((item.get("account") or {}).get("management_id") or "")
            for item in saved
        }
        existing_ids = {
            str(account.get("management_id") or "")
            for account in account_service.list_accounts()
        }
        updated_ids = [account_id for account_id in saved_ids if account_id in existing_ids]
        sync_errors = list(sync_result.get("errors") or [])
        result = {
            "added": sum(1 for item in saved if item.get("created")),
            "updated": sum(1 for item in saved if not item.get("created")),
            "skipped": len(errors),
            "synced": max(0, int(sync_result.get("synced") or 0)),
            "updated_ids": [value for value in updated_ids if value],
            "errors": sync_errors,
            "failed": len(records) - len(saved),
            "events": failed_events,
        }
        account_service.finish_refresh_progress(progress_id, result)


purchase_import_service = PurchaseImportService()
