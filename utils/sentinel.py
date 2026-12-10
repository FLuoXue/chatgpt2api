"""OpenAI auth sentinel challenge helpers.

Adapted from the MIT-licensed sentinel helper distributed with
yang0/magpie-gptfree, which attributes it to basketikun/chatgpt2api. This
module only builds the request value; it never logs request bodies or
credentials.
"""
from __future__ import annotations

import base64
import json
import random
import time
import uuid
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from curl_cffi.requests import Session


DEFAULT_SENTINEL_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/145.0.0.0 Safari/537.36"
)
DEFAULT_SENTINEL_SEC_CH_UA = '"Chromium";v="145", "Google Chrome";v="145", "Not/A)Brand";v="99"'


class SentinelTokenGenerator:
    """Generate the sentinel request and proof-of-work token values."""

    MAX_ATTEMPTS = 500_000
    ERROR_PREFIX = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D"

    def __init__(self, device_id: str, user_agent: str) -> None:
        self.device_id = device_id
        self.user_agent = user_agent
        self.session_id = str(uuid.uuid4())

    @staticmethod
    def _fnv1a_32(text: str) -> str:
        value = 2166136261
        for char in text:
            value ^= ord(char)
            value = (value * 16777619) & 0xFFFFFFFF
        value ^= value >> 16
        value = (value * 2246822507) & 0xFFFFFFFF
        value ^= value >> 13
        value = (value * 3266489909) & 0xFFFFFFFF
        value ^= value >> 16
        return format(value & 0xFFFFFFFF, "08x")

    def _config(self) -> list[object]:
        perf_now = random.uniform(1000, 50000)
        return [
            "1920x1080",
            time.strftime("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)", time.gmtime()),
            4294705152,
            random.random(),
            self.user_agent,
            "https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js",
            None,
            None,
            "en-US",
            random.random(),
            random.choice(("vendorSub-undefined", "plugins-undefined", "mimeTypes-undefined")),
            random.choice(("location", "implementation", "URL", "documentURI")),
            random.choice(("Object", "Function", "Array", "Number", "parseFloat")),
            perf_now,
            self.session_id,
            "",
            random.choice((4, 8, 12, 16)),
            time.time() * 1000 - perf_now,
        ]

    @staticmethod
    def _b64(value: object) -> str:
        return base64.b64encode(
            json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).decode("ascii")

    def requirements_token(self) -> str:
        config = self._config()
        config[3] = 1
        config[9] = round(random.uniform(5, 50))
        return "gAAAAAC" + self._b64(config)

    def proof_token(self, seed: str, difficulty: str) -> str:
        started = time.time()
        config = self._config()
        difficulty = str(difficulty or "0")
        for attempt in range(self.MAX_ATTEMPTS):
            config[3] = attempt
            config[9] = round((time.time() - started) * 1000)
            payload = self._b64(config)
            if self._fnv1a_32(seed + payload)[: len(difficulty)] <= difficulty:
                return "gAAAAAB" + payload + "~S"
        return "gAAAAAB" + self.ERROR_PREFIX + self._b64(str(None))


def build_sentinel_token(
    session: "Session",
    device_id: str,
    flow: str,
    *,
    user_agent: str = "",
    sec_ch_ua: str = "",
) -> tuple[str, str]:
    """Return ``(sentinel-header, oai-sc-cookie)`` for one auth step."""

    ua = user_agent or DEFAULT_SENTINEL_USER_AGENT
    ch_ua = sec_ch_ua or DEFAULT_SENTINEL_SEC_CH_UA
    generator = SentinelTokenGenerator(device_id, ua)
    response = session.post(
        "https://sentinel.openai.com/backend-api/sentinel/req",
        data=json.dumps(
            {"p": generator.requirements_token(), "id": device_id, "flow": flow},
            separators=(",", ":"),
        ),
        headers={
            "Content-Type": "text/plain;charset=UTF-8",
            "Referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html",
            "Origin": "https://sentinel.openai.com",
            "User-Agent": ua,
            "sec-ch-ua": ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
        },
        timeout=20,
        verify=False,
    )
    try:
        data = response.json() if getattr(response, "text", "") else {}
    except Exception:
        data = {}
    token = str(data.get("token") or "").strip() if isinstance(data, dict) else ""
    if int(getattr(response, "status_code", 0) or 0) != 200 or not token:
        raise RuntimeError("sentinel request failed")
    proof = data.get("proofofwork") if isinstance(data, dict) else None
    proof = proof if isinstance(proof, dict) else {}
    proof_value = (
        generator.proof_token(str(proof.get("seed") or ""), str(proof.get("difficulty") or "0"))
        if proof.get("required") and proof.get("seed")
        else generator.requirements_token()
    )
    sentinel_value = json.dumps(
        {"p": proof_value, "t": "", "c": token, "id": device_id, "flow": flow},
        separators=(",", ":"),
    )
    return sentinel_value, "0" + token
