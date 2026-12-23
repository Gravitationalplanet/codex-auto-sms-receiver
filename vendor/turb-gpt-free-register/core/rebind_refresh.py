# -*- coding: utf-8 -*-
"""2026-12-23: after email change, renew the sign-in state.

Reference: after change_email verify the previous access credential may be rejected (401).
Exchange the stored renewal credential for a fresh one, then verify via /backend-api/me.
If still rejected -> needs_relogin=True (email changed; sign in again with the new address).
"""
from __future__ import annotations

import json
import logging
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)


def _cfg_get(name, default=""):
    try:
        from config import codex as _cfg
        return getattr(_cfg, name, default)
    except Exception:
        return default


def refresh_session(rt_in: str) -> dict:
    out = {"ok": False, "access_token": "", "rt_out": "", "id_token": "", "error": ""}
    rt = str(rt_in or "").strip()
    if not rt:
        out["error"] = "no renewal credential"
        return out
    try:
        cid = str(_cfg_get("CODEX_CLIENT_ID", "") or "")
        form = urllib.parse.urlencode(
            {"grant_type": "refresh_token", "client_id": cid, "refresh_token": rt}
        ).encode()
        req = urllib.request.Request(
            "https://auth.openai.com/oauth/token",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        )
        payload = json.loads(urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "ignore"))
        at = str(payload.get("access_token") or "")
        if not at:
            out["error"] = "renew response missing access field: " + str(payload)[:120]
            return out
        out["ok"] = True
        out["access_token"] = at
        out["rt_out"] = str(payload.get("refresh_token") or rt)
        out["id_token"] = str(payload.get("id_token") or "")
        return out
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return out


def check_session(access_token: str):
    at = str(access_token or "").strip()
    if not at:
        return False, ""
    try:
        import requests
        hdrs = {"Accept": "*/*", "Referer": "https://chatgpt.com/"}
        hdrs["Authorization"] = "%s %s" % ("Bearer", at)
        r = requests.get("https://chatgpt.com/backend-api/me", headers=hdrs, timeout=25)
        if r.status_code != 200:
            return False, ""
        try:
            email = str((r.json() or {}).get("email") or "")
        except Exception:
            email = ""
        return True, email
    except Exception:
        return False, ""


def renew_after_rebind(rt_in: str) -> dict:
    rr = refresh_session(rt_in)
    out = dict(rr)
    out["needs_relogin"] = False
    out["email"] = ""
    if rr.get("ok"):
        ok, email = check_session(rr.get("access_token") or "")
        out["email"] = email
        if not ok:
            out["needs_relogin"] = True
    return out
