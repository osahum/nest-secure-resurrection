#!/usr/bin/env python3
"""Google Home Cloud-to-Cloud OAuth2 + Smart Home Fulfillment bridge for Wyse Nest Guard."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
from http import HTTPStatus
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import urllib.error
from urllib.parse import parse_qs, unquote_plus, urlencode, urlparse
import urllib.request

DEFAULT_GHOME_CONFIG_FILE = Path(
    "/var/lib/nest-guard-controller/owner-service-v2/accounts/ghome-config.json"
)
DEFAULT_SERVICE_ACCOUNT_FILE = Path(
    "/var/lib/nest-guard-controller/owner-service-v2/accounts/ghome-service-account.json"
)
DEFAULT_CLIENT_ID_PREFIX = "nsr-"
DEFAULT_AGENT_USER_ID = "nest-guard-home-owner"

HOMEGRAPH_SCOPE = "https://www.googleapis.com/auth/homegraph"
HOMEGRAPH_REPORT_STATE_URL = "https://homegraph.googleapis.com/v1/devices:reportStateAndNotification"
HOMEGRAPH_REQUEST_SYNC_URL = "https://homegraph.googleapis.com/v1/devices:requestSync"

AUTH_CODE_TTL_SEC = 300
ACCESS_TOKEN_TTL_SEC = 3600
MAX_BODY_BYTES = 65536
OAUTH_PIN_MAX_FAILS_IP = 5
OAUTH_PIN_MAX_FAILS_GLOBAL = 15
OAUTH_PIN_WINDOW_SEC = 900
OAUTH_PIN_LOCKOUT_SEC = 900
OAUTH_PIN_FAIL_DELAY_SEC = 0.25

_OCCUPANCY_SENSOR_CONFIG = [
    {
        "occupancySensorType": "PIR",
        "occupiedToUnoccupiedDelaySec": 15,
        "unoccupiedToOccupiedDelaySec": 0,
        "unoccupiedToOccupiedEventThreshold": 1,
    }
]
_GUARD_EXIT_DELAY_CHOICES = (0, 30, 60, 180)
_GUARD_EXIT_DELAY_SETTINGS = frozenset({"0", "30", "60", "180"})
_GUARD_MODE_TO_WIRE = {"off": 1, "home": 2, "away": 3}

_GUARD_TOGGLE_TO_OPTION = {
    "home_motion": "home_motion_enabled",
    "away_motion": "away_motion_enabled",
    "passcode_to_arm": "arming_requires_auth",
}
_GUARD_TOGGLE_KEYS = frozenset(_GUARD_TOGGLE_TO_OPTION.keys())

_DETECT_CHIME_MODE_TO_SETTING = {"OFF": "off", "SINGLE": "single", "DOUBLE": "double"}
_DETECT_CHIME_SETTING_TO_WIRE = {
    "off": ("OFF", 0),
    "single": ("SINGLE", 1),
    "double": ("DOUBLE", 2),
}
_DETECT_PATHLIGHT_MODE_TO_SETTING = {"OFF": "off", "LOW": "low", "MEDIUM": "low", "HIGH": "high"}
_DETECT_PATHLIGHT_SETTING_TO_WIRE = {
    "off": ("OFF", 1),
    "low": ("LOW", 2),
    "high": ("HIGH", 4),
}
_DETECT_TOGGLE_TO_FIELD = {
    "quiet_open": "quiet_open_enabled",
    "motion_sensor": "motion_enabled",
}
_DETECT_TOGGLE_KEYS = frozenset(_DETECT_TOGGLE_TO_FIELD.keys())

ALLOWED_REDIRECT_PREFIXES = (
    "https://oauth-redirect.googleusercontent.com/r/",
    "https://oauth-redirect-sandbox.googleusercontent.com/r/",
)
ALLOWED_REDIRECT_HOSTS = frozenset(
    {
        "oauth-redirect.googleusercontent.com",
        "oauth-redirect-sandbox.googleusercontent.com",
    }
)
_PREFIX_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,128}$")

# Google Smart Home StatusReport mapping from Guard blocking issue codes
_BLOCKING_CODE_TO_GHOME_STATUS: dict[int, tuple[str, bool, int]] = {
    1: ("deviceOpen", True, 0),
    4: ("deviceOpen", True, 0),
    10: ("lowBattery", False, 1),
    11: ("lowBattery", False, 0),
    12: ("deviceTampered", True, 0),
    14: ("deviceTampered", True, 0),
    17: ("deviceOffline", True, 0),
    19: ("deviceOffline", True, 0),
    20: ("deviceOpen", True, 0),
    22: ("needsAttention", False, 1),
    43: ("needsAttention", True, 0),
    49: ("needsAttention", True, 0),
    53: ("needsAttention", False, 1),
}


def is_valid_redirect_uri(uri: str) -> bool:
    """Only allow official Google Assistant / Smart Home OAuth redirect URIs."""
    if not uri or any(ch in uri for ch in "\r\n\t "):
        return False
    if not any(uri.startswith(prefix) for prefix in ALLOWED_REDIRECT_PREFIXES):
        return False
    parsed = urlparse(uri)
    if parsed.scheme != "https" or parsed.netloc not in ALLOWED_REDIRECT_HOSTS:
        return False
    if not parsed.path.startswith("/r/") or len(parsed.path) <= 3:
        return False
    if ".." in parsed.path.split("/"):
        return False
    return True


def _safe_forwarded_prefix(raw: str | None) -> str:
    if not raw:
        return ""
    candidate = raw.split(",")[0].strip().rstrip("/")
    if candidate and _PREFIX_RE.match(candidate) and ".." not in candidate.split("/"):
        return candidate
    return ""


def _build_redirect_location(redirect_uri: str, code: str, state: str) -> str:
    params: list[tuple[str, str]] = [("code", code)]
    if state:
        params.append(("state", state))
    sep = "&" if urlparse(redirect_uri).query else "?"
    return f"{redirect_uri}{sep}{urlencode(params)}"


def render_authorize_html(
    *,
    client_id: str,
    redirect_uri: str,
    state: str,
    form_action: str,
    error_message: str | None = None,
) -> str:
    """Render a warm, mobile-friendly Nest-style OAuth2 passcode consent page."""
    esc_client = html.escape(client_id, quote=True)
    esc_redirect = html.escape(redirect_uri, quote=True)
    esc_state = html.escape(state, quote=True)
    esc_action = html.escape(form_action, quote=True)
    err_block = ""
    if error_message:
        err_block = (
            '<div class="error" role="alert">'
            f"{html.escape(error_message)}"
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <title>Link Nest Guard to Google Home</title>
  <style>
    :root {{
      --bg: #f6f3ee;
      --card: #ffffff;
      --text: #1f1d1a;
      --muted: #6b655c;
      --border: #e5ded3;
      --accent: #1a73e8;
      --accent-hover: #1558b0;
      --input-bg: #faf8f5;
      --err-bg: #fce8e6;
      --err-text: #a50e0e;
      --shadow: 0 12px 32px rgba(31, 29, 26, 0.08);
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #141311;
        --card: #1e1c19;
        --text: #f3efe9;
        --muted: #a69e92;
        --border: #332f29;
        --accent: #8ab4f8;
        --accent-hover: #aecbfa;
        --input-bg: #272420;
        --err-bg: #3c1917;
        --err-text: #f6aea9;
        --shadow: 0 12px 32px rgba(0, 0, 0, 0.45);
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }}
    .card {{
      width: 100%;
      max-width: 400px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 24px;
      padding: 28px 24px 24px;
      box-shadow: var(--shadow);
    }}
    .badge {{
      width: 52px;
      height: 52px;
      border-radius: 16px;
      background: rgba(26, 115, 232, 0.12);
      color: var(--accent);
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto 16px;
      font-size: 24px;
      font-weight: 600;
    }}
    h1 {{
      margin: 0 0 8px;
      font-size: 22px;
      line-height: 1.25;
      text-align: center;
      font-weight: 600;
    }}
    p.subtitle {{
      margin: 0 0 22px;
      font-size: 14px;
      line-height: 1.5;
      color: var(--muted);
      text-align: center;
    }}
    .error {{
      margin-bottom: 16px;
      padding: 12px 14px;
      border-radius: 12px;
      background: var(--err-bg);
      color: var(--err-text);
      font-size: 14px;
      line-height: 1.4;
      text-align: center;
    }}
    label {{
      display: block;
      font-size: 13px;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 8px;
    }}
    input[type="password"], input[type="text"] {{
      width: 100%;
      padding: 14px 16px;
      font-size: 18px;
      letter-spacing: 0.14em;
      text-align: center;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      border: 1.5px solid var(--border);
      border-radius: 14px;
      background: var(--input-bg);
      color: var(--text);
      outline: none;
      margin-bottom: 18px;
    }}
    input[type="password"]:focus, input[type="text"]:focus {{
      border-color: var(--accent);
    }}
    button {{
      width: 100%;
      padding: 14px 18px;
      border: 0;
      border-radius: 14px;
      background: var(--accent);
      color: #ffffff;
      font-size: 16px;
      font-weight: 600;
      cursor: pointer;
    }}
    @media (prefers-color-scheme: dark) {{
      button {{
        color: #141311;
      }}
    }}
    button:hover {{
      background: var(--accent-hover);
    }}
    .footnote {{
      margin: 16px 0 0;
      font-size: 12px;
      line-height: 1.45;
      color: var(--muted);
      text-align: center;
    }}
  </style>
</head>
<body>
  <main class="card">
    <div class="badge" aria-hidden="true">&#x1F6E1;</div>
    <h1>Link Nest Guard to Google Home</h1>
    <p class="subtitle">Enter a one-time link code generated from your server (<code>POST /api/v1/ghome/link-code</code>) to authorize Google Home access.</p>
    {err_block}
    <form method="POST" action="{esc_action}">
      <input type="hidden" name="client_id" value="{esc_client}">
      <input type="hidden" name="redirect_uri" value="{esc_redirect}">
      <input type="hidden" name="state" value="{esc_state}">
      <label for="link_code">One-Time Link Code</label>
      <input id="link_code" name="link_code" type="text" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" placeholder="XXXX-XXXX-XXXX-XXXX" required autofocus>
      <button type="submit">Authorize</button>
    </form>
    <p class="footnote">One-time link codes expire after 5 minutes and cannot be reused.</p>
  </main>
</body>
</html>
"""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _exit_delay_mode_value(raw_sec: Any) -> str:
    try:
        iv = int(raw_sec)
    except (TypeError, ValueError):
        return "60"
    nearest = min(_GUARD_EXIT_DELAY_CHOICES, key=lambda v: abs(v - iv))
    return str(nearest)


def _detect_chime_setting(raw_mode: Any) -> str:
    key = str(raw_mode or "SINGLE").strip().upper()
    return _DETECT_CHIME_MODE_TO_SETTING.get(key, "single")


def _detect_pathlight_setting(raw_mode: Any) -> str:
    key = str(raw_mode or "LOW").strip().upper()
    return _DETECT_PATHLIGHT_MODE_TO_SETTING.get(key, "low")


def _build_detect_nicknames(fixture_label: str, where_label: str, placement: str) -> list[str]:
    placement_word = {
        "DOOR": "Door",
        "WINDOW": "Window",
        "WALL": "Motion Sensor",
        "OBJECT": "Sensor",
    }.get(str(placement or "").strip().upper(), "Sensor")

    candidates: list[str] = []
    fl = fixture_label.strip()
    wl = where_label.strip()
    if fl:
        candidates.append(fl)
        if not fl.lower().endswith("sensor"):
            candidates.append(f"{fl} sensor")
    if wl:
        candidates.append(f"{wl} {placement_word}")
        if not placement_word.lower().endswith("sensor"):
            candidates.append(f"{wl} sensor")

    out: list[str] = []
    seen: set[str] = set()
    for item in candidates:
        cleaned = " ".join(item.split())
        key = cleaned.lower()
        if cleaned and key not in seen:
            seen.add(key)
            out.append(cleaned)
    return out or ["Nest Detect"]


def _guard_descriptive_capacity(battery_pct: Any, battery_health: Any) -> str:
    health = str(battery_health or "").upper()
    if health in ("VERY_LOW", "CRITICAL"):
        return "CRITICALLY_LOW"
    if health == "LOW":
        return "LOW"
    if isinstance(battery_pct, (int, float)):
        pct = int(battery_pct)
        if pct >= 90:
            return "FULL"
        if pct >= 60:
            return "HIGH"
        if pct >= 30:
            return "MEDIUM"
        if pct >= 15:
            return "LOW"
        return "CRITICALLY_LOW"
    if health == "OK":
        return "FULL"
    return "HIGH"


def _detect_descriptive_capacity(battery_status: Any) -> str:
    health = str(battery_status or "").upper()
    if health == "OK":
        return "FULL"
    if health == "LOW":
        return "LOW"
    if health in ("VERY_LOW", "CRITICAL"):
        return "CRITICALLY_LOW"
    return "HIGH"


class HomeGraphClient:
    """Google HomeGraph API client (reportStateAndNotification & requestSync) with RS256 OAuth2."""

    def __init__(
        self,
        service_account_file: Path = DEFAULT_SERVICE_ACCOUNT_FILE,
        *,
        http_timeout: float = 10.0,
    ):
        self.service_account_file = Path(service_account_file)
        self.http_timeout = float(http_timeout)
        self._lock = threading.Lock()
        self._cached_sa_sig: tuple[int, int] | None = None
        self._cached_sa: dict[str, Any] | None = None
        self._cached_token: str | None = None
        self._cached_token_exp: float = 0.0

    def _load_service_account_locked(self) -> dict[str, Any] | None:
        if not self.service_account_file.exists():
            self._cached_sa_sig = None
            self._cached_sa = None
            self._cached_token = None
            self._cached_token_exp = 0.0
            return None
        try:
            st = self.service_account_file.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return None
        if sig == self._cached_sa_sig:
            return self._cached_sa
        self._cached_sa_sig = sig
        self._cached_token = None
        self._cached_token_exp = 0.0
        try:
            raw = json.loads(self.service_account_file.read_text(encoding="utf-8"))
        except Exception:
            self._cached_sa = None
            return None
        if not isinstance(raw, dict):
            self._cached_sa = None
            return None
        client_email = str(raw.get("client_email") or "").strip()
        private_key = str(raw.get("private_key") or "").strip()
        token_uri = str(raw.get("token_uri") or "").strip()
        if not client_email or not private_key or not token_uri or "PRIVATE KEY" not in private_key:
            self._cached_sa = None
            return None
        self._cached_sa = {
            "client_email": client_email,
            "private_key": private_key,
            "private_key_id": str(raw.get("private_key_id") or "").strip(),
            "token_uri": token_uri,
        }
        return self._cached_sa

    def is_configured(self) -> bool:
        with self._lock:
            return self._load_service_account_locked() is not None

    @staticmethod
    def _sign_rs256(private_key_pem: str, signing_input: bytes) -> bytes:
        try:
            from cryptography.hazmat.primitives import hashes, serialization  # type: ignore
            from cryptography.hazmat.primitives.asymmetric import padding  # type: ignore

            key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
            return key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        except ImportError:
            pass

        tmp_dir = tempfile.gettempdir()
        key_path = os.path.join(tmp_dir, f"ghome-sa-{os.getpid()}-{secrets.token_hex(8)}.pem")
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(private_key_pem)
                if not private_key_pem.endswith("\n"):
                    fh.write("\n")
            proc = subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", key_path],
                input=signing_input,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout:
                raise RuntimeError("OpenSSL RS256 signing failed")
            return proc.stdout
        finally:
            try:
                os.unlink(key_path)
            except OSError:
                pass

    def _build_jwt_assertion(self, sa: dict[str, Any], *, now: int | None = None) -> str:
        iat = int(time.time()) if now is None else int(now)
        header: dict[str, Any] = {"alg": "RS256", "typ": "JWT"}
        if sa.get("private_key_id"):
            header["kid"] = sa["private_key_id"]
        claims = {
            "iss": sa["client_email"],
            "scope": HOMEGRAPH_SCOPE,
            "aud": sa["token_uri"],
            "iat": iat,
            "exp": iat + 3600,
        }
        header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        claims_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
        sig = self._sign_rs256(sa["private_key"], signing_input)
        return f"{header_b64}.{claims_b64}.{_b64url_encode(sig)}"

    def _get_access_token(self) -> str:
        with self._lock:
            sa = self._load_service_account_locked()
            if sa is None:
                raise RuntimeError("HomeGraph service account not configured")
            now = time.time()
            if self._cached_token and now < self._cached_token_exp:
                return self._cached_token
            sa_copy = dict(sa)
            sa_sig = self._cached_sa_sig

        assertion = self._build_jwt_assertion(sa_copy)
        form = urlencode(
            {
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": assertion,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            sa_copy["token_uri"],
            data=form,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=self.http_timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        token = str(body.get("access_token") or "").strip()
        if not token:
            raise RuntimeError("OAuth2 token response missing access_token")
        try:
            expires_in = int(body.get("expires_in") or 3600)
        except (TypeError, ValueError):
            expires_in = 3600
        # Cache for ~50 minutes (or expires_in - 300s, whichever is shorter)
        ttl = max(60, min(expires_in - 300, 3000))
        with self._lock:
            if self._cached_sa_sig == sa_sig:
                self._cached_token = token
                self._cached_token_exp = time.time() + ttl
        return token

    def _post_homegraph(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.is_configured():
            return {"ok": False, "error": "homegraph_not_configured"}
        try:
            token = self._get_access_token()
        except urllib.error.HTTPError as exc:
            return {"ok": False, "status": int(exc.code), "error": f"oauth_http_{exc.code}"}
        except Exception as exc:
            return {"ok": False, "error": f"oauth_error:{type(exc).__name__}"}

        raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=raw_body,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout) as resp:
                code = int(getattr(resp, "status", 200))
                resp.read()
                return {"ok": 200 <= code < 300, "status": code}
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                with self._lock:
                    self._cached_token = None
                    self._cached_token_exp = 0.0
            return {"ok": False, "status": int(exc.code), "error": f"http_{exc.code}"}
        except Exception as exc:
            return {"ok": False, "error": f"request_error:{type(exc).__name__}"}

    def report_state(
        self,
        agent_user_id: str,
        states_dict: dict[str, Any],
        *,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        req_id = request_id or secrets.token_hex(12)
        payload = {
            "requestId": req_id,
            "agentUserId": str(agent_user_id),
            "payload": {
                "devices": {
                    "states": states_dict,
                }
            },
        }
        res = self._post_homegraph(HOMEGRAPH_REPORT_STATE_URL, payload)
        res["requestId"] = req_id
        return res

    def request_sync(self, agent_user_id: str) -> dict[str, Any]:
        payload = {
            "agentUserId": str(agent_user_id),
            "async": True,
        }
        return self._post_homegraph(HOMEGRAPH_REQUEST_SYNC_URL, payload)


def _render_error_html(title: str, message: str) -> str:
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{html.escape(title)}</title></head>"
        "<body style='font-family:system-ui,sans-serif;padding:32px;max-width:420px;margin:auto;'>"
        f"<h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>"
        "</body></html>"
    )


class GoogleHomeBridge:
    """Manages OAuth2 account linking and Google Smart Home C2C fulfillment."""

    def __init__(
        self,
        ctx: Any,
        api_module: Any,
        config_file: Path = DEFAULT_GHOME_CONFIG_FILE,
        service_account_file: Path = DEFAULT_SERVICE_ACCOUNT_FILE,
        enabled: bool | None = None,
    ):
        self._ctx = ctx
        self._api = api_module
        self.config_file = config_file
        self.homegraph = HomeGraphClient(service_account_file)
        self._lock = threading.Lock()
        self._hg_lock = threading.Lock()
        self._auth_rate_lock = threading.Lock()
        self._oauth_ip_fails: dict[str, list[float]] = {}
        self._oauth_ip_lockout_until: dict[str, float] = {}
        self._oauth_global_fails: list[float] = []
        self._oauth_global_lockout_until: float = 0.0
        self._pin_fail_delay_sec: float = OAUTH_PIN_FAIL_DELAY_SEC
        self._last_reported_sig: str | None = None
        self._last_topology_sig: str | None = None
        # In-memory short-lived single-use authorization codes & OAuth link codes
        self._auth_codes: dict[str, dict[str, Any]] = {}
        self._link_codes: dict[str, float] = {}
        self.allow_pin_link: bool = os.environ.get("NSR_GHOME_ALLOW_PIN_LINK", "").strip().lower() in ("1", "true", "yes", "on")
        self.enabled = self._resolve_enabled(enabled)
        if self.enabled:
            self.ensure_config()

    def _resolve_enabled(self, explicit: bool | None) -> bool:
        if explicit is not None:
            return bool(explicit)
        env_val = os.environ.get("NSR_GHOME_ENABLED", "").strip().lower()
        if env_val in ("1", "true", "yes", "on"):
            return True
        if env_val in ("0", "false", "no", "off"):
            return False
        # Disabled by default on fresh installs to avoid exposing an unauthenticated OAuth PIN form.
        # Auto-enable only if an existing installation already configured/linked Google Home.
        if self.homegraph.is_configured():
            return True
        if self.config_file.exists():
            try:
                raw = json.loads(self.config_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and (raw.get("enabled") is True or bool(raw.get("refresh_tokens"))):
                    return True
            except Exception:
                pass
        return False

    @property
    def homegraph_enabled(self) -> bool:
        return self.enabled and self.homegraph.is_configured()

    # ───────────────────── Persistent Config & Tokens ─────────────────────

    def ensure_config(self) -> dict[str, Any]:
        with self._lock:
            return self._load_or_init_locked()

    def _load_or_init_locked(self) -> dict[str, Any]:
        loaded: dict[str, Any] = {}
        needs_save = False
        if self.config_file.exists():
            try:
                raw = json.loads(self.config_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    loaded = raw
                else:
                    needs_save = True
            except Exception:
                needs_save = True
        else:
            needs_save = True

        client_id = str(loaded.get("client_id") or "").strip()
        if not client_id:
            client_id = f"{DEFAULT_CLIENT_ID_PREFIX}{secrets.token_hex(12)}"
            needs_save = True

        client_secret = str(loaded.get("client_secret") or "").strip()
        if len(client_secret) < 32:
            client_secret = secrets.token_hex(32)
            needs_save = True

        agent_user_id = str(loaded.get("agent_user_id") or "").strip()
        if not agent_user_id:
            agent_user_id = DEFAULT_AGENT_USER_ID
            needs_save = True

        refresh_tokens = loaded.get("refresh_tokens")
        if not isinstance(refresh_tokens, dict):
            refresh_tokens = {}
            needs_save = True

        access_tokens = loaded.get("access_tokens")
        if not isinstance(access_tokens, dict):
            access_tokens = {}
            needs_save = True

        cfg = {
            "client_id": client_id,
            "client_secret": client_secret,
            "agent_user_id": agent_user_id,
            "refresh_tokens": refresh_tokens,
            "access_tokens": access_tokens,
        }
        if needs_save:
            self._api._atomic_write_json(self.config_file, cfg, 0o600)
        else:
            os.chmod(self.config_file, 0o600)
        return cfg

    def _save_config_locked(self, cfg: dict[str, Any]) -> None:
        now = time.time()
        at = cfg.get("access_tokens")
        if isinstance(at, dict):
            cfg["access_tokens"] = {
                k: v
                for k, v in at.items()
                if isinstance(v, dict) and float(v.get("expires_at", 0)) > now
            }
        self._api._atomic_write_json(self.config_file, cfg, 0o600)

    def _prune_auth_codes_locked(self) -> None:
        now = time.time()
        expired = [k for k, v in self._auth_codes.items() if float(v.get("expires_at", 0)) <= now]
        for k in expired:
            self._auth_codes.pop(k, None)

    def _create_auth_code(self, client_id: str, redirect_uri: str, agent_user_id: str) -> str:
        code = secrets.token_urlsafe(32)
        with self._lock:
            self._prune_auth_codes_locked()
            self._auth_codes[code] = {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "agent_user_id": agent_user_id,
                "expires_at": time.time() + AUTH_CODE_TTL_SEC,
            }
        return code

    def _consume_auth_code(self, code: str, client_id: str, redirect_uri: str | None) -> dict[str, Any] | None:
        if not code:
            return None
        with self._lock:
            self._prune_auth_codes_locked()
            matched_key: str | None = None
            for k in list(self._auth_codes.keys()):
                if hmac.compare_digest(code, k):
                    matched_key = k
            if matched_key is None:
                return None
            entry = self._auth_codes.pop(matched_key, None)
            if not entry or float(entry.get("expires_at", 0)) <= time.time():
                return None
            if not hmac.compare_digest(client_id, str(entry.get("client_id", ""))):
                return None
            if redirect_uri and entry.get("redirect_uri") != redirect_uri:
                return None
            return entry

    def _issue_tokens(self, agent_user_id: str, *, include_refresh: bool) -> dict[str, Any]:
        now = int(time.time())
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32) if include_refresh else None
        with self._lock:
            cfg = self._load_or_init_locked()
            cfg["access_tokens"][access_token] = {
                "agent_user_id": agent_user_id,
                "created_at": now,
                "expires_at": now + ACCESS_TOKEN_TTL_SEC,
            }
            if refresh_token is not None:
                cfg["refresh_tokens"][refresh_token] = {
                    "agent_user_id": agent_user_id,
                    "created_at": now,
                }
            self._save_config_locked(cfg)
        resp: dict[str, Any] = {
            "token_type": "Bearer",
            "access_token": access_token,
            "expires_in": ACCESS_TOKEN_TTL_SEC,
        }
        if refresh_token is not None:
            resp["refresh_token"] = refresh_token
        return resp

    def _validate_refresh_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        with self._lock:
            cfg = self._load_or_init_locked()
            matched: dict[str, Any] | None = None
            for k, v in cfg.get("refresh_tokens", {}).items():
                if hmac.compare_digest(token, str(k)) and isinstance(v, dict):
                    matched = dict(v)
            return matched

    def _validate_access_token(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        now = time.time()
        with self._lock:
            cfg = self._load_or_init_locked()
            matched: dict[str, Any] | None = None
            for k, v in cfg.get("access_tokens", {}).items():
                if hmac.compare_digest(token, str(k)) and isinstance(v, dict):
                    if float(v.get("expires_at", 0)) > now:
                        matched = dict(v)
            return matched

    def _revoke_agent_user(self, agent_user_id: str) -> None:
        with self._lock:
            cfg = self._load_or_init_locked()
            cfg["access_tokens"] = {
                k: v
                for k, v in cfg.get("access_tokens", {}).items()
                if not isinstance(v, dict) or v.get("agent_user_id") != agent_user_id
            }
            cfg["refresh_tokens"] = {
                k: v
                for k, v in cfg.get("refresh_tokens", {}).items()
                if not isinstance(v, dict) or v.get("agent_user_id") != agent_user_id
            }
            self._save_config_locked(cfg)
            for k in list(self._auth_codes.keys()):
                if self._auth_codes[k].get("agent_user_id") == agent_user_id:
                    self._auth_codes.pop(k, None)
        with self._hg_lock:
            self._last_reported_sig = None

    def has_linked_account(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, DEFAULT_AGENT_USER_ID
        now = time.time()
        with self._lock:
            cfg = self._load_or_init_locked()
            agent_user_id = str(cfg.get("agent_user_id") or DEFAULT_AGENT_USER_ID)
            has_refresh = bool(cfg.get("refresh_tokens"))
            has_access = any(
                isinstance(v, dict) and float(v.get("expires_at", 0)) > now
                for v in (cfg.get("access_tokens") or {}).values()
            )
            return (has_refresh or has_access), agent_user_id

    # ───────────────────── HTTP Helpers ─────────────────────

    @staticmethod
    def _send_html(handler: Any, code: int, body_html: str) -> None:
        raw = body_html.encode("utf-8")
        handler.send_response(code)
        handler.send_header("Content-Type", "text/html; charset=utf-8")
        handler.send_header("Content-Length", str(len(raw)))
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Pragma", "no-cache")
        handler.send_header("X-Frame-Options", "DENY")
        handler.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; "
            "form-action 'self' https://oauth-redirect.googleusercontent.com "
            "https://oauth-redirect-sandbox.googleusercontent.com",
        )
        handler.end_headers()
        handler.wfile.write(raw)

    @staticmethod
    def _send_redirect(handler: Any, location: str) -> None:
        handler.send_response(HTTPStatus.FOUND)
        handler.send_header("Location", location)
        handler.send_header("Content-Length", "0")
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("Pragma", "no-cache")
        handler.end_headers()

    @staticmethod
    def _read_raw_body(handler: Any) -> bytes:
        try:
            length = int(handler.headers.get("Content-Length") or "0")
        except ValueError as exc:
            handler.close_connection = True
            raise ValueError("Invalid Content-Length") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            handler.close_connection = True
            raise ValueError("Invalid request body length")
        return handler.rfile.read(length) if length > 0 else b""

    @staticmethod
    def _drain_or_close(handler: Any) -> None:
        """Drain unread POST body bytes so HTTP/1.1 keep-alive proxies (Traefik) stay in sync."""
        try:
            length = int(handler.headers.get("Content-Length") or "0")
        except ValueError:
            handler.close_connection = True
            return
        if 0 < length <= MAX_BODY_BYTES:
            handler.rfile.read(length)
        elif length > MAX_BODY_BYTES or length < 0:
            handler.close_connection = True

    def _verify_user_pin(self, pin: str) -> tuple[dict[str, Any] | None, str | None]:
        cleaned = str(pin or "").strip()
        if not cleaned:
            return None, "Please enter your Nest Guard passcode."
        raw = self._api.load_settings_raw(self._ctx.settings_file)
        tz_off = self._api.resolve_utc_offset_minutes(raw)
        users = self._api._normalize_users_from_settings(raw)
        matched: dict[str, Any] | None = None
        for user in users:
            if hmac.compare_digest(cleaned, str(user.get("pin", ""))):
                matched = user
        if matched is None:
            return None, "Incorrect passcode. Please try again."
        if not matched.get("user_enabled", True):
            return None, "That passcode is currently paused."
        if not self._api.is_schedule_active(matched.get("schedule"), tz_off):
            return None, "That passcode is outside its scheduled hours."
        return matched, None

    def _client_ip_key(self, handler: Any) -> str:
        addr = getattr(handler, "client_address", None)
        if isinstance(addr, (tuple, list)) and addr:
            return str(addr[0])
        return "unknown"

    def issue_link_code(self, ttl_sec: int = 300) -> dict[str, Any]:
        """Generate a high-entropy, single-use, short-lived link code for Google Home OAuth."""
        alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 unambiguous chars -> 16 chars = 80 bits entropy
        raw_chars = "".join(secrets.choice(alphabet) for _ in range(16))
        formatted = "-".join(raw_chars[i : i + 4] for i in range(0, 16, 4))
        digest = hashlib.sha256(raw_chars.encode("ascii")).hexdigest()
        ttl = max(30, min(int(ttl_sec), 900))
        now = time.time()
        expires_at = now + ttl
        with self._lock:
            self._link_codes = {k: exp for k, exp in self._link_codes.items() if exp > now}
            # Keep at most 10 active link codes in memory
            if len(self._link_codes) >= 10:
                oldest = min(self._link_codes, key=lambda k: self._link_codes[k])
                self._link_codes.pop(oldest, None)
            self._link_codes[digest] = expires_at
        return {
            "ok": True,
            "link_code": formatted,
            "expires_in_sec": ttl,
            "single_use": True,
        }

    def _consume_link_code(self, submitted: str) -> bool:
        cleaned = re.sub(r"[\s-]+", "", str(submitted or "")).upper()
        if len(cleaned) < 12:
            return False
        candidate_digest = hashlib.sha256(cleaned.encode("ascii", errors="ignore")).hexdigest()
        now = time.time()
        with self._lock:
            self._link_codes = {k: exp for k, exp in self._link_codes.items() if exp > now}
            matched_key: str | None = None
            for k in list(self._link_codes.keys()):
                if hmac.compare_digest(candidate_digest, k):
                    matched_key = k
            if matched_key is not None:
                self._link_codes.pop(matched_key, None)
                return True
        return False

    def _acquire_oauth_attempt(self, ip_key: str) -> tuple[bool, int, float, bool]:
        """Atomically check lockout AND reserve an attempt slot before credential verification.

        Closes parallel-burst races: even if N threads enter simultaneously, strictly at most
        OAUTH_PIN_MAX_FAILS_IP (per IP) / OAUTH_PIN_MAX_FAILS_GLOBAL (global) attempts can
        ever proceed to verification within the sliding window.

        Returns (already_locked, retry_after, attempt_ts, reached_lockout_on_failure).
        """
        now = time.monotonic()
        cutoff = now - OAUTH_PIN_WINDOW_SEC
        with self._auth_rate_lock:
            until = max(
                self._oauth_global_lockout_until,
                self._oauth_ip_lockout_until.get(ip_key, 0.0),
            )
            if until > now:
                return True, max(1, int(until - now)), now, True

            self._oauth_global_fails = [t for t in self._oauth_global_fails if t >= cutoff]
            ip_list = [t for t in self._oauth_ip_fails.get(ip_key, []) if t >= cutoff]

            if len(ip_list) >= OAUTH_PIN_MAX_FAILS_IP or len(self._oauth_global_fails) >= OAUTH_PIN_MAX_FAILS_GLOBAL:
                if len(ip_list) >= OAUTH_PIN_MAX_FAILS_IP:
                    self._oauth_ip_lockout_until[ip_key] = now + OAUTH_PIN_LOCKOUT_SEC
                if len(self._oauth_global_fails) >= OAUTH_PIN_MAX_FAILS_GLOBAL:
                    self._oauth_global_lockout_until = now + OAUTH_PIN_LOCKOUT_SEC
                until = max(
                    self._oauth_global_lockout_until,
                    self._oauth_ip_lockout_until.get(ip_key, 0.0),
                )
                return True, max(1, int(until - now)), now, True

            # Reserve slot BEFORE verifying credential
            self._oauth_global_fails.append(now)
            ip_list.append(now)
            self._oauth_ip_fails[ip_key] = ip_list
            hit_limit = (
                len(ip_list) >= OAUTH_PIN_MAX_FAILS_IP
                or len(self._oauth_global_fails) >= OAUTH_PIN_MAX_FAILS_GLOBAL
            )
            return False, 0, now, hit_limit

    def _finalize_oauth_failure(self, ip_key: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - OAUTH_PIN_WINDOW_SEC
        with self._auth_rate_lock:
            self._oauth_global_fails = [t for t in self._oauth_global_fails if t >= cutoff]
            ip_list = [t for t in self._oauth_ip_fails.get(ip_key, []) if t >= cutoff]
            self._oauth_ip_fails[ip_key] = ip_list
            locked = False
            if len(ip_list) >= OAUTH_PIN_MAX_FAILS_IP:
                self._oauth_ip_lockout_until[ip_key] = now + OAUTH_PIN_LOCKOUT_SEC
                locked = True
            if len(self._oauth_global_fails) >= OAUTH_PIN_MAX_FAILS_GLOBAL:
                self._oauth_global_lockout_until = now + OAUTH_PIN_LOCKOUT_SEC
                locked = True
            if locked:
                until = max(
                    self._oauth_global_lockout_until,
                    self._oauth_ip_lockout_until.get(ip_key, 0.0),
                )
                return True, max(1, int(until - now))
            return False, 0

    def _release_oauth_attempt_on_success(self, ip_key: str, attempt_ts: float) -> None:
        with self._auth_rate_lock:
            try:
                self._oauth_global_fails.remove(attempt_ts)
            except ValueError:
                pass
            self._oauth_ip_fails.pop(ip_key, None)
            self._oauth_ip_lockout_until.pop(ip_key, None)

    # ───────────────────── HTTP Route Dispatch ─────────────────────

    def handle_get(self, handler: Any, parsed: Any) -> bool:
        path = parsed.path
        if not self.enabled:
            if path.startswith("/ghome/"):
                handler._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "Google Home bridge is disabled. Set NSR_GHOME_ENABLED=1 to enable."},
                )
                return True
            return False
        if path == "/ghome/oauth/authorize":
            self._handle_oauth_authorize_get(handler, parsed)
            return True
        if path.startswith("/ghome/"):
            handler._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return True
        return False

    def handle_post(self, handler: Any, parsed: Any) -> bool:
        path = parsed.path
        if not self.enabled:
            if path.startswith("/ghome/"):
                self._drain_or_close(handler)
                handler._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "Google Home bridge is disabled. Set NSR_GHOME_ENABLED=1 to enable."},
                )
                return True
            return False
        if path == "/ghome/oauth/authorize":
            self._handle_oauth_authorize_post(handler)
            return True
        if path == "/ghome/oauth/token":
            self._handle_oauth_token_post(handler)
            return True
        if path == "/ghome/fulfillment":
            self._handle_fulfillment_post(handler)
            return True
        if path.startswith("/ghome/"):
            handler._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return True
        return False

    # ───────────────────── OAuth2 Endpoints ─────────────────────

    def _form_action_for(self, handler: Any) -> str:
        prefix = _safe_forwarded_prefix(handler.headers.get("X-Forwarded-Prefix"))
        if prefix:
            return f"{prefix}/ghome/oauth/authorize"
        return "authorize"

    def _handle_oauth_authorize_get(self, handler: Any, parsed: Any) -> None:
        qs = parse_qs(parsed.query, keep_blank_values=True)
        client_id = (qs.get("client_id") or [""])[0].strip()
        redirect_uri = (qs.get("redirect_uri") or [""])[0].strip()
        state = (qs.get("state") or [""])[0]
        response_type = (qs.get("response_type") or [""])[0].strip()

        cfg = self.ensure_config()
        if not client_id or not hmac.compare_digest(client_id, cfg["client_id"]):
            self._send_html(
                handler,
                HTTPStatus.BAD_REQUEST,
                _render_error_html("Invalid Request", "Unrecognized client_id."),
            )
            return
        if response_type != "code":
            self._send_html(
                handler,
                HTTPStatus.BAD_REQUEST,
                _render_error_html("Invalid Request", "response_type must be code."),
            )
            return
        if not is_valid_redirect_uri(redirect_uri):
            self._send_html(
                handler,
                HTTPStatus.BAD_REQUEST,
                _render_error_html("Invalid Request", "Invalid redirect_uri."),
            )
            return

        page = render_authorize_html(
            client_id=client_id,
            redirect_uri=redirect_uri,
            state=state,
            form_action=self._form_action_for(handler),
        )
        self._send_html(handler, HTTPStatus.OK, page)

    def _handle_oauth_authorize_post(self, handler: Any) -> None:
        try:
            raw_body = self._read_raw_body(handler)
            form = parse_qs(raw_body.decode("utf-8"), keep_blank_values=True)
        except Exception:
            self._send_html(
                handler,
                HTTPStatus.BAD_REQUEST,
                _render_error_html("Invalid Request", "Could not parse form submission."),
            )
            return

        client_id = (form.get("client_id") or [""])[0].strip()
        redirect_uri = (form.get("redirect_uri") or [""])[0].strip()
        state = (form.get("state") or [""])[0]
        submitted_code = (form.get("link_code") or form.get("pin") or form.get("passcode") or [""])[0]

        cfg = self.ensure_config()
        if not client_id or not hmac.compare_digest(client_id, cfg["client_id"]):
            self._send_html(
                handler,
                HTTPStatus.BAD_REQUEST,
                _render_error_html("Invalid Request", "Unrecognized client_id."),
            )
            return
        if not is_valid_redirect_uri(redirect_uri):
            self._send_html(
                handler,
                HTTPStatus.BAD_REQUEST,
                _render_error_html("Invalid Request", "Invalid redirect_uri."),
            )
            return

        ip_key = self._client_ip_key(handler)
        locked, retry_after, attempt_ts, _ = self._acquire_oauth_attempt(ip_key)
        if locked:
            body_html = _render_error_html(
                "Too Many Attempts",
                f"Too many failed authorization attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
            )
            raw_html = body_html.encode("utf-8")
            handler.send_response(HTTPStatus.TOO_MANY_REQUESTS)
            handler.send_header("Content-Type", "text/html; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw_html)))
            handler.send_header("Retry-After", str(retry_after))
            handler.send_header("Cache-Control", "no-store")
            handler.end_headers()
            handler.wfile.write(raw_html)
            return

        authorized = self._consume_link_code(submitted_code)
        err_msg: str | None = None
        if not authorized and self.allow_pin_link:
            matched_user, err_msg = self._verify_user_pin(submitted_code)
            authorized = matched_user is not None

        if not authorized:
            now_locked, retry_after = self._finalize_oauth_failure(ip_key)
            if self._pin_fail_delay_sec > 0:
                time.sleep(self._pin_fail_delay_sec)
            if now_locked:
                body_html = _render_error_html(
                    "Too Many Attempts",
                    f"Too many failed authorization attempts. Try again in {max(1, (retry_after + 59) // 60)} minute(s).",
                )
                raw_html = body_html.encode("utf-8")
                handler.send_response(HTTPStatus.TOO_MANY_REQUESTS)
                handler.send_header("Content-Type", "text/html; charset=utf-8")
                handler.send_header("Content-Length", str(len(raw_html)))
                handler.send_header("Retry-After", str(retry_after))
                handler.send_header("Cache-Control", "no-store")
                handler.end_headers()
                handler.wfile.write(raw_html)
                return
            page = render_authorize_html(
                client_id=client_id,
                redirect_uri=redirect_uri,
                state=state,
                form_action=self._form_action_for(handler),
                error_message=err_msg or "Invalid or expired one-time link code. Generate a new code via POST /api/v1/ghome/link-code.",
            )
            self._send_html(handler, HTTPStatus.OK, page)
            return

        self._release_oauth_attempt_on_success(ip_key, attempt_ts)
        code = self._create_auth_code(client_id, redirect_uri, cfg["agent_user_id"])
        location = _build_redirect_location(redirect_uri, code, state)
        self._send_redirect(handler, location)

    def _extract_token_params(self, handler: Any) -> dict[str, str]:
        raw_body = self._read_raw_body(handler)
        ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        text = raw_body.decode("utf-8") if raw_body else ""
        if ctype == "application/json" or (not ctype and text.lstrip().startswith("{")):
            parsed = json.loads(text) if text.strip() else {}
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object")
            return {str(k): "" if v is None else str(v) for k, v in parsed.items()}
        form = parse_qs(text, keep_blank_values=True)
        return {k: (vals[0] if vals else "") for k, vals in form.items()}

    def _authenticate_oauth_client(
        self, handler: Any, params: dict[str, str], cfg: dict[str, Any]
    ) -> tuple[bool, int]:
        auth_hdr = (handler.headers.get("Authorization") or "").strip()
        used_basic = False
        supplied_id = ""
        supplied_secret = ""

        if auth_hdr.lower().startswith("basic "):
            used_basic = True
            b64_part = auth_hdr[6:].strip()
            try:
                decoded = base64.b64decode(b64_part, validate=True).decode("utf-8")
                if ":" not in decoded:
                    return False, HTTPStatus.UNAUTHORIZED
                raw_id, raw_secret = decoded.split(":", 1)
                if hmac.compare_digest(raw_id, cfg["client_id"]) and hmac.compare_digest(
                    raw_secret, cfg["client_secret"]
                ):
                    return True, HTTPStatus.OK
                # RFC 6749 §2.3.1 allows URL-encoded Basic credentials
                if hmac.compare_digest(unquote_plus(raw_id), cfg["client_id"]) and hmac.compare_digest(
                    unquote_plus(raw_secret), cfg["client_secret"]
                ):
                    return True, HTTPStatus.OK
                return False, HTTPStatus.UNAUTHORIZED
            except Exception:
                return False, HTTPStatus.UNAUTHORIZED
        else:
            supplied_id = str(params.get("client_id") or "")
            supplied_secret = str(params.get("client_secret") or "")
            ok = hmac.compare_digest(supplied_id, cfg["client_id"]) and hmac.compare_digest(
                supplied_secret, cfg["client_secret"]
            )
            return ok, (HTTPStatus.OK if ok else (HTTPStatus.UNAUTHORIZED if used_basic else HTTPStatus.BAD_REQUEST))

    def _handle_oauth_token_post(self, handler: Any) -> None:
        try:
            params = self._extract_token_params(handler)
        except Exception:
            handler._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
            return

        cfg = self.ensure_config()
        client_ok, fail_status = self._authenticate_oauth_client(handler, params, cfg)
        if not client_ok:
            handler._send_json(fail_status, {"error": "invalid_client"})
            return

        grant_type = str(params.get("grant_type") or "").strip()
        if grant_type == "authorization_code":
            code = str(params.get("code") or "").strip()
            redirect_uri = str(params.get("redirect_uri") or "").strip() or None
            entry = self._consume_auth_code(code, cfg["client_id"], redirect_uri)
            if entry is None:
                handler._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_grant"})
                return
            token_resp = self._issue_tokens(str(entry["agent_user_id"]), include_refresh=True)
            handler._send_json(HTTPStatus.OK, token_resp)
            return

        if grant_type == "refresh_token":
            refresh_token = str(params.get("refresh_token") or "").strip()
            entry = self._validate_refresh_token(refresh_token)
            if entry is None:
                handler._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_grant"})
                return
            token_resp = self._issue_tokens(
                str(entry.get("agent_user_id") or cfg["agent_user_id"]),
                include_refresh=False,
            )
            handler._send_json(HTTPStatus.OK, token_resp)
            return

        handler._send_json(HTTPStatus.BAD_REQUEST, {"error": "unsupported_grant_type"})

    # ───────────────────── Smart Home Fulfillment ─────────────────────

    def _handle_fulfillment_post(self, handler: Any) -> None:
        auth = (handler.headers.get("Authorization") or "").strip()
        if not auth.startswith("Bearer "):
            self._drain_or_close(handler)
            handler._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return
        supplied_token = auth[7:].strip()
        token_entry = self._validate_access_token(supplied_token)
        if token_entry is None:
            self._drain_or_close(handler)
            handler._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return

        try:
            raw_body = self._read_raw_body(handler)
            body = json.loads(raw_body.decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("JSON body must be an object")
        except Exception:
            handler._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
            return

        request_id = str(body.get("requestId") or "")
        inputs = body.get("inputs")
        if not isinstance(inputs, list) or not inputs or not isinstance(inputs[0], dict):
            handler._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request"})
            return

        first_input = inputs[0]
        intent = str(first_input.get("intent") or "")
        inp_payload = first_input.get("payload") if isinstance(first_input.get("payload"), dict) else {}
        agent_user_id = str(token_entry.get("agent_user_id") or DEFAULT_AGENT_USER_ID)

        ids: list[str] = []
        if intent == "action.devices.QUERY" and isinstance(inp_payload.get("devices"), list):
            ids = [
                str(d.get("id"))
                for d in inp_payload["devices"]
                if isinstance(d, dict) and d.get("id")
            ]
        elif intent == "action.devices.EXECUTE" and isinstance(inp_payload.get("commands"), list):
            for cb in inp_payload["commands"]:
                if isinstance(cb, dict) and isinstance(cb.get("devices"), list):
                    for d in cb["devices"]:
                        if isinstance(d, dict) and d.get("id"):
                            ids.append(str(d["id"]))
        print(f"[wyse-ghome] intent={intent} devices={ids}", flush=True)

        if intent == "action.devices.SYNC":
            handler._send_json(HTTPStatus.OK, self._handle_sync(request_id, agent_user_id))
            return
        if intent == "action.devices.QUERY":
            handler._send_json(HTTPStatus.OK, self._handle_query(request_id, inp_payload))
            return
        if intent == "action.devices.EXECUTE":
            handler._send_json(HTTPStatus.OK, self._handle_execute(request_id, inp_payload))
            return
        if intent == "action.devices.DISCONNECT":
            self._revoke_agent_user(agent_user_id)
            handler._send_json(HTTPStatus.OK, {})
            return

        handler._send_json(
            HTTPStatus.BAD_REQUEST,
            {"requestId": request_id, "error": "unsupported_intent"},
        )

    def _read_current_status(self) -> dict[str, Any] | None:
        if not self._ctx.state_file.exists():
            return None
        try:
            return self._api.build_normalized_status(
                self._ctx.state_file,
                self._ctx.settings_file,
                history_store=self._ctx.history,
                remote_control_supported=self._ctx.remote_control_supported,
                detects_state_file=self._ctx.detects_state_file,
            )
        except Exception:
            return None

    def _handle_sync(self, request_id: str, agent_user_id: str) -> dict[str, Any]:
        settings_data = self._api.load_settings_raw(self._ctx.settings_file)
        guard_options = self._api.normalize_guard_options(settings_data)
        status = self._read_current_status()
        if status is not None and isinstance(status.get("detects"), list):
            detects = status["detects"]
        else:
            detects = self._api.decode_detects_state(self._ctx.detects_state_file, settings_data, None)

        guard_label = str(guard_options.get("guard_label") or "Nest Guard")
        guard_room = str(guard_options.get("guard_room") or "")
        will_report_state = self.homegraph_enabled

        guard_device: dict[str, Any] = {
            "id": "nest-guard",
            "type": "action.devices.types.AIRPURIFIER",
            "traits": [
                "action.devices.traits.OnOff",
                "action.devices.traits.Modes",
                "action.devices.traits.Toggles",
                "action.devices.traits.EnergyStorage",
            ],
            "name": {
                "defaultNames": ["Nest Guard"],
                "name": guard_label,
                "nicknames": [
                    "Nest Guard",
                    "Guard",
                    "Security",
                    "Home Security",
                    "Alarm",
                    "House Alarm",
                    "Home Alarm",
                ],
            },
            "roomHint": guard_room,
            "willReportState": will_report_state,
            "attributes": {
                "commandOnlyOnOff": False,
                "availableModes": [
                    {
                        "name": "guard_mode",
                        "name_values": [
                            {
                                "name_synonym": ["Guard mode", "Security mode", "Mode", "Arm mode"],
                                "lang": "en",
                            }
                        ],
                        "settings": [
                            {
                                "setting_name": "off",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["Off", "Disarmed", "Disarm"],
                                        "lang": "en",
                                    }
                                ],
                            },
                            {
                                "setting_name": "home",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["Home", "Home and Guarding", "Stay", "Night"],
                                        "lang": "en",
                                    }
                                ],
                            },
                            {
                                "setting_name": "away",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["Away", "Away and Guarding", "Full"],
                                        "lang": "en",
                                    }
                                ],
                            },
                        ],
                        "ordered": True,
                    },
                    {
                        "name": "exit_delay",
                        "name_values": [
                            {
                                "name_synonym": ["Exit delay", "Countdown", "Exit countdown"],
                                "lang": "en",
                            }
                        ],
                        "settings": [
                            {
                                "setting_name": "0",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["Off", "Instant", "0 seconds"],
                                        "lang": "en",
                                    }
                                ],
                            },
                            {
                                "setting_name": "30",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["30s", "30 seconds"],
                                        "lang": "en",
                                    }
                                ],
                            },
                            {
                                "setting_name": "60",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["1 min", "1 minute", "60 seconds"],
                                        "lang": "en",
                                    }
                                ],
                            },
                            {
                                "setting_name": "180",
                                "setting_values": [
                                    {
                                        "setting_synonym": ["3 min", "3 minutes", "180 seconds"],
                                        "lang": "en",
                                    }
                                ],
                            },
                        ],
                        "ordered": True,
                    },
                ],
                "availableToggles": [
                    {
                        "name": "home_motion",
                        "name_values": [
                            {
                                "name_synonym": ["Home motion", "Indoor motion when home"],
                                "lang": "en",
                            }
                        ],
                    },
                    {
                        "name": "away_motion",
                        "name_values": [
                            {
                                "name_synonym": ["Away motion", "Indoor motion when away"],
                                "lang": "en",
                            }
                        ],
                    },
                    {
                        "name": "passcode_to_arm",
                        "name_values": [
                            {
                                "name_synonym": ["Passcode to arm", "Require passcode"],
                                "lang": "en",
                            }
                        ],
                    },
                ],
                "queryOnlyEnergyStorage": True,
                "isRechargeable": True,
            },
            "deviceInfo": {
                "manufacturer": "Nest",
                "model": "Nest Guard",
            },
        }

        house_motion_device: dict[str, Any] = {
            "id": "nest-house-motion",
            "type": "action.devices.types.SENSOR",
            "traits": [
                "action.devices.traits.OccupancySensing",
            ],
            "name": {
                "defaultNames": ["House Motion"],
                "name": "House Motion",
                "nicknames": [
                    "House Motion",
                    "Home Motion",
                    "Movement in the house",
                    "House Movement",
                    "Indoor Motion",
                ],
            },
            "roomHint": guard_room or "Home",
            "willReportState": will_report_state,
            "attributes": {
                "occupancySensorConfiguration": list(_OCCUPANCY_SENSOR_CONFIG),
            },
            "deviceInfo": {
                "manufacturer": "Nest",
                "model": "Nest Whole-Home Motion",
            },
        }

        devices: list[dict[str, Any]] = [guard_device, house_motion_device]
        for det in detects:
            node_id = str(det.get("node_id") or "").lower()
            if not node_id:
                continue
            fixture_label = str(det.get("fixture_label") or "Nest Detect")
            where_label = str(det.get("where_label") or "")
            placement = str(det.get("placement") or "DOOR")
            devices.append(
                {
                    "id": f"nest-detect-{node_id}",
                    "type": "action.devices.types.SENSOR",
                    "traits": [
                        "action.devices.traits.OpenClose",
                        "action.devices.traits.OccupancySensing",
                        "action.devices.traits.Modes",
                        "action.devices.traits.Toggles",
                        "action.devices.traits.EnergyStorage",
                    ],
                    "name": {
                        "defaultNames": ["Nest Detect"],
                        "name": fixture_label,
                        "nicknames": _build_detect_nicknames(fixture_label, where_label, placement),
                    },
                    "roomHint": where_label,
                    "willReportState": will_report_state,
                    "attributes": {
                        "discreteOnlyOpenClose": True,
                        "queryOnlyOpenClose": True,
                        "occupancySensorConfiguration": list(_OCCUPANCY_SENSOR_CONFIG),
                        "availableModes": [
                            {
                                "name": "door_chime",
                                "name_values": [
                                    {
                                        "name_synonym": ["Door chime", "Open chime", "Chime sound", "Chime"],
                                        "lang": "en",
                                    }
                                ],
                                "settings": [
                                    {
                                        "setting_name": "off",
                                        "setting_values": [
                                            {
                                                "setting_synonym": ["Off", "Silent"],
                                                "lang": "en",
                                            }
                                        ],
                                    },
                                    {
                                        "setting_name": "single",
                                        "setting_values": [
                                            {
                                                "setting_synonym": ["Single", "Single chime"],
                                                "lang": "en",
                                            }
                                        ],
                                    },
                                    {
                                        "setting_name": "double",
                                        "setting_values": [
                                            {
                                                "setting_synonym": ["Double", "Double chime"],
                                                "lang": "en",
                                            }
                                        ],
                                    },
                                ],
                                "ordered": True,
                            },
                            {
                                "name": "pathlight",
                                "name_values": [
                                    {
                                        "name_synonym": ["Pathlight", "Night light", "Pathlight brightness"],
                                        "lang": "en",
                                    }
                                ],
                                "settings": [
                                    {
                                        "setting_name": "off",
                                        "setting_values": [
                                            {
                                                "setting_synonym": ["Off"],
                                                "lang": "en",
                                            }
                                        ],
                                    },
                                    {
                                        "setting_name": "low",
                                        "setting_values": [
                                            {
                                                "setting_synonym": ["Low", "Dim"],
                                                "lang": "en",
                                            }
                                        ],
                                    },
                                    {
                                        "setting_name": "high",
                                        "setting_values": [
                                            {
                                                "setting_synonym": ["High", "Bright", "On"],
                                                "lang": "en",
                                            }
                                        ],
                                    },
                                ],
                                "ordered": True,
                            },
                        ],
                        "availableToggles": [
                            {
                                "name": "quiet_open",
                                "name_values": [
                                    {
                                        "name_synonym": ["Quiet Open", "Silent exit"],
                                        "lang": "en",
                                    }
                                ],
                            },
                            {
                                "name": "motion_sensor",
                                "name_values": [
                                    {
                                        "name_synonym": ["Motion detection", "Motion sensor"],
                                        "lang": "en",
                                    }
                                ],
                            },
                        ],
                        "queryOnlyEnergyStorage": True,
                        "isRechargeable": False,
                    },
                    "deviceInfo": {
                        "manufacturer": "Nest",
                        "model": "Nest Detect",
                    },
                }
            )

        return {
            "requestId": request_id,
            "payload": {
                "agentUserId": agent_user_id,
                "devices": devices,
            },
        }

    @staticmethod
    def _is_house_motion_active(status: dict[str, Any] | None) -> bool:
        if not isinstance(status, dict):
            return False
        if bool(status.get("ambient_motion_detected")):
            return True
        detects = status.get("detects")
        if isinstance(detects, list):
            return any(isinstance(d, dict) and bool(d.get("motion_detected")) for d in detects)
        return False

    @staticmethod
    def _build_guard_status_report(status: dict[str, Any]) -> list[dict[str, Any]]:
        report: list[dict[str, Any]] = []
        seen_codes: set[str] = set()

        def _add(status_code: str, blocking: bool, priority: int) -> None:
            if status_code in seen_codes:
                return
            seen_codes.add(status_code)
            report.append(
                {
                    "blocking": blocking,
                    "deviceTarget": "nest-guard",
                    "priority": priority,
                    "statusCode": status_code,
                }
            )

        for issue in status.get("blocking_issues") or []:
            if not isinstance(issue, dict):
                continue
            code = issue.get("code")
            if code in (50, 54):
                continue
            gh_code, blocking, priority = _BLOCKING_CODE_TO_GHOME_STATUS.get(
                code, ("needsAttention", True, 1)
            )
            _add(gh_code, blocking, priority)

        if status.get("tamper_state") == "TAMPERED":
            _add("deviceTampered", True, 0)

        power = status.get("power") or {}
        if power.get("ac_present") is False:
            _add("powerFailure", False, 1)
        if power.get("battery_health") in ("LOW", "VERY_LOW"):
            _add("lowBattery", False, 0 if power.get("battery_health") == "VERY_LOW" else 1)

        if status.get("combined_alarm_state") in ("PREALARMING", "ALARMING"):
            _add("needsAttention", True, 0)

        return report

    def _build_guard_query_state(
        self, status: dict[str, Any] | None, *, include_status: bool = True
    ) -> dict[str, Any]:
        if status is None:
            out: dict[str, Any] = {"online": False}
            if include_status:
                out["status"] = "OFFLINE"
            return out
        online = bool(status.get("online"))
        arm_mode = str(status.get("arm_mode") or "DISARMED")
        arm_state = str(status.get("arm_state") or "DISARMED")
        is_armed = arm_mode in ("HOME_AND_GUARDING", "AWAY_AND_GUARDING") and arm_state in (
            "ARMING",
            "ARMED",
        )
        if not is_armed:
            guard_mode = "off"
        elif arm_mode == "AWAY_AND_GUARDING":
            guard_mode = "away"
        else:
            guard_mode = "home"

        guard_options = status.get("guard_options")
        if not isinstance(guard_options, dict):
            guard_options = self._api.normalize_guard_options(
                self._api.load_settings_raw(self._ctx.settings_file)
            )

        power = status.get("power") if isinstance(status.get("power"), dict) else {}
        ac_present = bool(power.get("ac_present"))
        battery_pct = power.get("battery_pct")
        battery_health = power.get("battery_health")
        is_charging = bool(ac_present and isinstance(battery_pct, (int, float)) and int(battery_pct) < 100)

        state: dict[str, Any] = {
            "online": online,
            "on": is_armed,
            "currentModeSettings": self._guard_mode_settings(guard_options, guard_mode=guard_mode),
            "currentToggleSettings": self._guard_toggle_settings(guard_options),
            "isPluggedIn": ac_present,
            "isCharging": is_charging,
            "descriptiveCapacityRemaining": _guard_descriptive_capacity(battery_pct, battery_health),
        }
        if include_status:
            state["status"] = "SUCCESS" if online else "OFFLINE"
        if isinstance(battery_pct, (int, float)):
            state["capacityRemaining"] = [{"rawValue": int(battery_pct), "unit": "PERCENTAGE"}]
        return state

    def _build_house_motion_query_state(
        self, status: dict[str, Any] | None, *, include_status: bool = True
    ) -> dict[str, Any]:
        if status is None:
            out: dict[str, Any] = {"online": False}
            if include_status:
                out["status"] = "OFFLINE"
            return out
        online = bool(status.get("online"))
        house_motion = self._is_house_motion_active(status)
        state: dict[str, Any] = {
            "online": online,
            "occupancy": "OCCUPIED" if house_motion else "UNOCCUPIED",
        }
        if include_status:
            state["status"] = "SUCCESS" if online else "OFFLINE"
        return state

    @staticmethod
    def _build_detect_query_state(det: dict[str, Any], *, include_status: bool = True) -> dict[str, Any]:
        det_online = bool(det.get("online"))
        batt = det.get("battery_status") or det.get("battery_health")
        is_wall = str(det.get("placement") or "DOOR").upper() == "WALL"
        state: dict[str, Any] = {
            "online": det_online,
            "openPercent": 0 if is_wall else (100 if det.get("open_close_state") == "OPEN" else 0),
            "occupancy": "OCCUPIED" if det.get("motion_detected") else "UNOCCUPIED",
            "currentModeSettings": {
                "door_chime": _detect_chime_setting(det.get("chime_mode")),
                "pathlight": _detect_pathlight_setting(det.get("pathlight_mode")),
            },
            "currentToggleSettings": {
                "quiet_open": bool(det.get("quiet_open_enabled", True)),
                "motion_sensor": bool(det.get("motion_enabled", True)),
            },
            "descriptiveCapacityRemaining": _detect_descriptive_capacity(batt),
        }
        if include_status:
            state["status"] = "SUCCESS" if det_online else "OFFLINE"
        return state

    def _handle_query(self, request_id: str, inp_payload: dict[str, Any]) -> dict[str, Any]:
        requested = inp_payload.get("devices") if isinstance(inp_payload.get("devices"), list) else []
        status = self._read_current_status()
        detects_by_id: dict[str, dict[str, Any]] = {}
        if status is not None and isinstance(status.get("detects"), list):
            for det in status["detects"]:
                nid = str(det.get("node_id") or "").lower()
                if nid:
                    detects_by_id[f"nest-detect-{nid}"] = det

        out_devices: dict[str, Any] = {}
        for item in requested:
            if not isinstance(item, dict):
                continue
            dev_id = str(item.get("id") or "")
            if not dev_id:
                continue
            if dev_id == "nest-guard":
                out_devices[dev_id] = self._build_guard_query_state(status, include_status=True)
            elif dev_id == "nest-house-motion":
                out_devices[dev_id] = self._build_house_motion_query_state(status, include_status=True)
            elif dev_id in detects_by_id:
                out_devices[dev_id] = self._build_detect_query_state(
                    detects_by_id[dev_id], include_status=True
                )
            else:
                out_devices[dev_id] = {
                    "online": False,
                    "status": "ERROR",
                    "errorCode": "deviceNotFound",
                }

        return {
            "requestId": request_id,
            "payload": {
                "devices": out_devices,
            },
        }

    def build_all_device_states(self, status: dict[str, Any] | None = None) -> dict[str, Any]:
        st = status if status is not None else self._read_current_status()
        states: dict[str, Any] = {
            "nest-guard": self._build_guard_query_state(st, include_status=False),
            "nest-house-motion": self._build_house_motion_query_state(st, include_status=False),
        }
        if st is not None and isinstance(st.get("detects"), list):
            for det in st["detects"]:
                nid = str(det.get("node_id") or "").lower()
                if nid:
                    states[f"nest-detect-{nid}"] = self._build_detect_query_state(
                        det, include_status=False
                    )
        return states

    def _compute_topology_sig(self, status: dict[str, Any] | None = None) -> str:
        settings_data = self._api.load_settings_raw(self._ctx.settings_file)
        guard_options = self._api.normalize_guard_options(settings_data)
        if status is not None and isinstance(status.get("detects"), list):
            detects = status["detects"]
        else:
            detects = self._api.decode_detects_state(
                self._ctx.detects_state_file, settings_data, None
            )
        det_tuples = sorted(
            (
                str(d.get("node_id") or "").lower(),
                str(d.get("fixture_label") or "Nest Detect"),
                str(d.get("where_label") or ""),
                str(d.get("placement") or ""),
            )
            for d in detects
            if d.get("node_id")
        )
        topo = {
            "guard_label": str(guard_options.get("guard_label") or "Nest Guard"),
            "guard_room": str(guard_options.get("guard_room") or ""),
            "detects": det_tuples,
        }
        return json.dumps(topo, sort_keys=True, separators=(",", ":"))

    def report_state_async(self, status: dict[str, Any] | None = None, *, force: bool = False) -> bool:
        if not self.homegraph.is_configured():
            return False
        linked, agent_user_id = self.has_linked_account()
        if not linked:
            return False
        states = self.build_all_device_states(status)
        sig = json.dumps(states, sort_keys=True, separators=(",", ":"))
        with self._hg_lock:
            if not force and sig == self._last_reported_sig:
                return False
            self._last_reported_sig = sig

        def _worker() -> None:
            res = self.homegraph.report_state(agent_user_id, states)
            if not res.get("ok"):
                with self._hg_lock:
                    if self._last_reported_sig == sig:
                        self._last_reported_sig = None
                sys.stderr.write(
                    f"[wyse-ghome] HomeGraph reportState failed: {res.get('error') or res.get('status')}\n"
                )

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def request_sync_async(self) -> bool:
        if not self.homegraph.is_configured():
            return False
        linked, agent_user_id = self.has_linked_account()
        if not linked:
            return False

        def _worker() -> None:
            res = self.homegraph.request_sync(agent_user_id)
            if not res.get("ok"):
                sys.stderr.write(
                    f"[wyse-ghome] HomeGraph requestSync failed: {res.get('error') or res.get('status')}\n"
                )

        threading.Thread(target=_worker, daemon=True).start()
        return True

    def sync_if_topology_changed(self, status: dict[str, Any] | None = None) -> bool:
        sig = self._compute_topology_sig(status)
        with self._hg_lock:
            if self._last_topology_sig is None:
                self._last_topology_sig = sig
                return False
            if sig == self._last_topology_sig:
                return False
            self._last_topology_sig = sig
        return self.request_sync_async()

    def notify_sync(self) -> bool:
        try:
            sig = self._compute_topology_sig()
            with self._hg_lock:
                self._last_topology_sig = sig
        except Exception:
            pass
        return self.request_sync_async()

    def trigger_sync_and_report_now(self) -> dict[str, Any]:
        configured = self.homegraph.is_configured()
        linked, agent_user_id = self.has_linked_account()
        if not configured:
            return {
                "ok": False,
                "configured": False,
                "linked": linked,
                "error": "HomeGraph service account not configured",
            }
        if not linked:
            return {
                "ok": False,
                "configured": True,
                "linked": False,
                "error": "No linked Google Home account",
            }
        sync_res = self.homegraph.request_sync(agent_user_id)
        states = self.build_all_device_states()
        report_res = self.homegraph.report_state(agent_user_id, states)
        if report_res.get("ok"):
            sig = json.dumps(states, sort_keys=True, separators=(",", ":"))
            with self._hg_lock:
                self._last_reported_sig = sig
        return {
            "ok": bool(sync_res.get("ok") and report_res.get("ok")),
            "configured": True,
            "linked": True,
            "agent_user_id": agent_user_id,
            "request_sync": sync_res,
            "report_state": report_res,
            "device_count": len(states),
        }

    def _verify_challenge_pin(
        self, challenge: Any, users: list[dict[str, Any]], tz_off: int
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        pin = str(challenge.get("pin") or "").strip() if isinstance(challenge, dict) else ""
        if not pin:
            return None, {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "challengeNeeded",
                "challengeNeeded": {"type": "pinNeeded"},
            }
        matched: dict[str, Any] | None = None
        for user in users:
            if hmac.compare_digest(pin, str(user.get("pin", ""))):
                if user.get("user_enabled", True) and self._api.is_schedule_active(
                    user.get("schedule"), tz_off
                ):
                    matched = user
        if matched is None:
            return None, {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "challengeNeeded",
                "challengeNeeded": {"type": "challengeFailedPinNeeded"},
            }
        return matched, None

    @staticmethod
    def _owner_user_id(users: list[dict[str, Any]]) -> str:
        owner = (
            next((u for u in users if u.get("dict_key") == 1 and u.get("enabled", True)), None)
            or next((u for u in users if u.get("dict_key") == 1), None)
            or next((u for u in users if u.get("enabled", True)), users[0] if users else None)
        )
        return str(owner["user_id"]) if owner else "18b4300000000001"

    def _dispatch_arm_mode(self, mode_val: int, actor_uid: str) -> dict[str, Any]:
        args_hex = self._api._build_arm_command_args_hex(mode_val, actor_uid)
        with self._ctx._cmd_lock:
            return self._api.dispatch_guard_command(
                self._ctx.command_file,
                self._ctx.command_result_file,
                profile_id="0x235a0303",
                command_type=1,
                schema_version=5,
                args_tlv_hex=args_hex,
            )

    @staticmethod
    def _guard_mode_settings(guard_options: dict[str, Any], *, guard_mode: str) -> dict[str, str]:
        return {
            "guard_mode": guard_mode,
            "exit_delay": _exit_delay_mode_value(guard_options.get("exit_allowance_sec", 60)),
        }

    @staticmethod
    def _guard_toggle_settings(guard_options: dict[str, Any]) -> dict[str, bool]:
        return {
            "home_motion": bool(guard_options.get("home_motion_enabled", False)),
            "away_motion": bool(guard_options.get("away_motion_enabled", True)),
            "passcode_to_arm": bool(guard_options.get("arming_requires_auth", False)),
        }

    @staticmethod
    def _detect_mode_settings(det: dict[str, Any]) -> dict[str, str]:
        return {
            "door_chime": _detect_chime_setting(det.get("chime_mode")),
            "pathlight": _detect_pathlight_setting(det.get("pathlight_mode")),
        }

    @staticmethod
    def _detect_toggle_settings(det: dict[str, Any]) -> dict[str, bool]:
        return {
            "quiet_open": bool(det.get("quiet_open_enabled", True)),
            "motion_sensor": bool(det.get("motion_enabled", True)),
        }

    def _load_or_find_detect_entry(
        self, nid: str, raw: dict[str, Any]
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        detects = self._api._normalize_detects_from_settings(raw)
        cur_entry = next((d for d in detects if d["node_id"] == nid), None)
        if cur_entry is None:
            live_detects = self._api.decode_detects_state(self._ctx.detects_state_file, raw, None)
            live_match = next(
                (d for d in live_detects if str(d.get("node_id") or "").lower() == nid), None
            )
            if live_match is None:
                return detects, None
            cur_entry = self._api.normalize_detect_entry(live_match)
        return detects, cur_entry

    def _execute_arm_disarm(self, execution: dict[str, Any]) -> dict[str, Any]:
        params = execution.get("params") if isinstance(execution.get("params"), dict) else {}
        arm_param = params.get("arm")
        cancel_param = bool(params.get("cancel", False))

        raw = self._api.load_settings_raw(self._ctx.settings_file)
        guard_options = self._api.normalize_guard_options(raw)
        users = self._api._normalize_users_from_settings(raw)
        actor_uid = self._owner_user_id(users)

        is_disarm = (arm_param is False) or cancel_param
        is_arm = (arm_param is True) and not cancel_param

        if not is_disarm and not is_arm:
            return {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "notSupported",
            }

        if is_disarm:
            # Convenient voice disarm: execute immediately with active Owner actor (no PIN challenge)
            res = self._dispatch_arm_mode(1, actor_uid)
            if not res.get("ok"):
                return {
                    "ids": ["nest-guard"],
                    "status": "ERROR",
                    "errorCode": "transientError",
                }
            return {
                "ids": ["nest-guard"],
                "status": "SUCCESS",
                "states": {
                    "online": True,
                    "isArmed": False,
                    "on": False,
                    "currentModeSettings": self._guard_mode_settings(guard_options, guard_mode="off"),
                    "currentToggleSettings": self._guard_toggle_settings(guard_options),
                },
            }

        # Arming path (immediate, no PIN challenge, never triggers siren/panic)
        arm_level_in = str(params.get("armLevel") or "").strip().upper()
        if arm_level_in == "L2":
            mode_val = 3  # AWAY_AND_GUARDING
            resolved_level = "L2"
            guard_mode = "away"
        else:
            mode_val = 2  # HOME_AND_GUARDING
            resolved_level = "L1"
            guard_mode = "home"

        res = self._dispatch_arm_mode(mode_val, actor_uid)
        if not res.get("ok"):
            return {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "transientError",
            }
        states: dict[str, Any] = {
            "online": True,
            "isArmed": True,
            "on": True,
            "currentArmLevel": resolved_level,
            "currentModeSettings": self._guard_mode_settings(guard_options, guard_mode=guard_mode),
            "currentToggleSettings": self._guard_toggle_settings(guard_options),
        }
        exit_sec = int(guard_options.get("exit_allowance_sec") or 0)
        if exit_sec > 0:
            states["exitAllowance"] = exit_sec
        return {
            "ids": ["nest-guard"],
            "status": "SUCCESS",
            "states": states,
        }

    def _execute_on_off(self, execution: dict[str, Any]) -> dict[str, Any]:
        params = execution.get("params") if isinstance(execution.get("params"), dict) else {}
        on_val = params.get("on")
        if not isinstance(on_val, bool):
            return {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "notSupported",
            }

        raw = self._api.load_settings_raw(self._ctx.settings_file)
        guard_options = self._api.normalize_guard_options(raw)
        users = self._api._normalize_users_from_settings(raw)
        owner_uid = self._owner_user_id(users)

        if on_val:
            cur_status = self._read_current_status()
            if cur_status is not None:
                cur_mode = str(cur_status.get("arm_mode") or "DISARMED")
                cur_state = str(cur_status.get("arm_state") or "DISARMED")
                if cur_mode in ("HOME_AND_GUARDING", "AWAY_AND_GUARDING") and cur_state in (
                    "ARMING",
                    "ARMED",
                ):
                    guard_mode = "away" if cur_mode == "AWAY_AND_GUARDING" else "home"
                    return {
                        "ids": ["nest-guard"],
                        "status": "SUCCESS",
                        "states": {
                            "online": True,
                            "on": True,
                            "currentModeSettings": self._guard_mode_settings(
                                guard_options, guard_mode=guard_mode
                            ),
                            "currentToggleSettings": self._guard_toggle_settings(guard_options),
                        },
                    }
            res = self._dispatch_arm_mode(2, owner_uid)
            if not res.get("ok"):
                return {
                    "ids": ["nest-guard"],
                    "status": "ERROR",
                    "errorCode": "transientError",
                }
            return {
                "ids": ["nest-guard"],
                "status": "SUCCESS",
                "states": {
                    "online": True,
                    "on": True,
                    "currentModeSettings": self._guard_mode_settings(guard_options, guard_mode="home"),
                    "currentToggleSettings": self._guard_toggle_settings(guard_options),
                },
            }

        # Convenient mode: 1-tap touch disarm directly using Owner's user_id (no PIN challenge)
        res = self._dispatch_arm_mode(1, owner_uid)
        if not res.get("ok"):
            return {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "transientError",
            }
        return {
            "ids": ["nest-guard"],
            "status": "SUCCESS",
            "states": {
                "online": True,
                "on": False,
                "currentModeSettings": self._guard_mode_settings(guard_options, guard_mode="off"),
                "currentToggleSettings": self._guard_toggle_settings(guard_options),
            },
        }

    def _execute_guard_set_modes(self, execution: dict[str, Any]) -> dict[str, Any]:
        params = execution.get("params") if isinstance(execution.get("params"), dict) else {}
        updates = params.get("updateModeSettings")
        if not isinstance(updates, dict) or not updates:
            return {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "notSupported",
            }

        target_guard_mode: str | None = None
        target_exit_delay: int | None = None
        for key, val in updates.items():
            skey = str(key)
            if not isinstance(val, str):
                return {
                    "ids": ["nest-guard"],
                    "status": "ERROR",
                    "errorCode": "notSupported",
                }
            sval = val.strip().lower()
            if skey == "guard_mode":
                if sval not in _GUARD_MODE_TO_WIRE:
                    return {
                        "ids": ["nest-guard"],
                        "status": "ERROR",
                        "errorCode": "notSupported",
                    }
                target_guard_mode = sval
            elif skey == "exit_delay":
                if sval not in _GUARD_EXIT_DELAY_SETTINGS:
                    return {
                        "ids": ["nest-guard"],
                        "status": "ERROR",
                        "errorCode": "notSupported",
                    }
                target_exit_delay = int(sval)
            else:
                return {
                    "ids": ["nest-guard"],
                    "status": "ERROR",
                    "errorCode": "notSupported",
                }

        with self._ctx._settings_lock:
            raw = self._api.load_settings_raw(self._ctx.settings_file)
            users = self._api._normalize_users_from_settings(raw)
            owner_uid = self._owner_user_id(users)

            if target_exit_delay is not None:
                saved = self._api.save_settings_with_users(
                    self._ctx.settings_file,
                    users,
                    guard_options={"exit_allowance_sec": target_exit_delay},
                )
                guard_options = self._api.normalize_guard_options(saved)
            else:
                guard_options = self._api.normalize_guard_options(raw)

        if target_guard_mode is not None:
            res = self._dispatch_arm_mode(_GUARD_MODE_TO_WIRE[target_guard_mode], owner_uid)
            if not res.get("ok"):
                return {
                    "ids": ["nest-guard"],
                    "status": "ERROR",
                    "errorCode": "transientError",
                }
            is_armed = target_guard_mode != "off"
            resolved_mode = target_guard_mode
        else:
            cur_status = self._read_current_status()
            cur_mode = str(cur_status.get("arm_mode") or "DISARMED") if isinstance(cur_status, dict) else "DISARMED"
            cur_state = str(cur_status.get("arm_state") or "DISARMED") if isinstance(cur_status, dict) else "DISARMED"
            is_armed = cur_mode in ("HOME_AND_GUARDING", "AWAY_AND_GUARDING") and cur_state in (
                "ARMING",
                "ARMED",
            )
            if not is_armed:
                resolved_mode = "off"
            elif cur_mode == "AWAY_AND_GUARDING":
                resolved_mode = "away"
            else:
                resolved_mode = "home"

        return {
            "ids": ["nest-guard"],
            "status": "SUCCESS",
            "states": {
                "online": True,
                "on": is_armed,
                "currentModeSettings": self._guard_mode_settings(guard_options, guard_mode=resolved_mode),
                "currentToggleSettings": self._guard_toggle_settings(guard_options),
            },
        }

    def _execute_guard_set_toggles(self, execution: dict[str, Any]) -> dict[str, Any]:
        params = execution.get("params") if isinstance(execution.get("params"), dict) else {}
        updates = params.get("updateToggleSettings")
        if not isinstance(updates, dict) or not updates:
            return {
                "ids": ["nest-guard"],
                "status": "ERROR",
                "errorCode": "notSupported",
            }
        opt_patch: dict[str, Any] = {}
        for key, val in updates.items():
            skey = str(key)
            if skey not in _GUARD_TOGGLE_KEYS or not isinstance(val, bool):
                return {
                    "ids": ["nest-guard"],
                    "status": "ERROR",
                    "errorCode": "notSupported",
                }
            opt_patch[_GUARD_TOGGLE_TO_OPTION[skey]] = val

        with self._ctx._settings_lock:
            raw = self._api.load_settings_raw(self._ctx.settings_file)
            users = self._api._normalize_users_from_settings(raw)
            saved = self._api.save_settings_with_users(
                self._ctx.settings_file,
                users,
                guard_options=opt_patch,
            )
            guard_options = self._api.normalize_guard_options(saved)

        return {
            "ids": ["nest-guard"],
            "status": "SUCCESS",
            "states": {
                "online": True,
                "currentToggleSettings": self._guard_toggle_settings(guard_options),
            },
        }

    def _execute_detect_set_modes(self, dev_id: str, execution: dict[str, Any]) -> dict[str, Any]:
        params = execution.get("params") if isinstance(execution.get("params"), dict) else {}
        updates = params.get("updateModeSettings")
        if not isinstance(updates, dict) or not updates:
            return {
                "ids": [dev_id],
                "status": "ERROR",
                "errorCode": "notSupported",
            }

        target_chime: str | None = None
        target_pathlight: str | None = None
        for key, val in updates.items():
            skey = str(key)
            if not isinstance(val, str):
                return {
                    "ids": [dev_id],
                    "status": "ERROR",
                    "errorCode": "notSupported",
                }
            sval = val.strip().lower()
            if skey == "door_chime":
                if sval not in _DETECT_CHIME_SETTING_TO_WIRE:
                    return {
                        "ids": [dev_id],
                        "status": "ERROR",
                        "errorCode": "notSupported",
                    }
                target_chime = sval
            elif skey == "pathlight":
                if sval not in _DETECT_PATHLIGHT_SETTING_TO_WIRE:
                    return {
                        "ids": [dev_id],
                        "status": "ERROR",
                        "errorCode": "notSupported",
                    }
                target_pathlight = sval
            else:
                return {
                    "ids": [dev_id],
                    "status": "ERROR",
                    "errorCode": "notSupported",
                }

        nid = dev_id[len("nest-detect-"):].lower()
        with self._ctx._settings_lock:
            raw = self._api.load_settings_raw(self._ctx.settings_file)
            users = self._api._normalize_users_from_settings(raw)
            detects, cur_entry = self._load_or_find_detect_entry(nid, raw)
            if cur_entry is None:
                return {
                    "ids": [dev_id],
                    "status": "ERROR",
                    "errorCode": "deviceNotFound",
                }

            patch = dict(cur_entry)
            if target_chime is not None:
                chime_mode, chime_sound = _DETECT_CHIME_SETTING_TO_WIRE[target_chime]
                patch["chime_mode"] = chime_mode
                patch["chime_sound"] = chime_sound
            if target_pathlight is not None:
                pathlight_mode, pathlight_brightness = _DETECT_PATHLIGHT_SETTING_TO_WIRE[target_pathlight]
                patch["pathlight_mode"] = pathlight_mode
                patch["pathlight_brightness"] = pathlight_brightness

            updated_entry = self._api.normalize_detect_entry({**patch, "node_id": nid})
            if any(d["node_id"] == nid for d in detects):
                updated_list = [updated_entry if d["node_id"] == nid else d for d in detects]
            else:
                updated_list = detects + [updated_entry]
            self._api.save_settings_with_users(self._ctx.settings_file, users, detects=updated_list)

        return {
            "ids": [dev_id],
            "status": "SUCCESS",
            "states": {
                "online": True,
                "currentModeSettings": self._detect_mode_settings(updated_entry),
                "currentToggleSettings": self._detect_toggle_settings(updated_entry),
            },
        }

    def _execute_detect_set_toggles(self, dev_id: str, execution: dict[str, Any]) -> dict[str, Any]:
        params = execution.get("params") if isinstance(execution.get("params"), dict) else {}
        updates = params.get("updateToggleSettings")
        if not isinstance(updates, dict) or not updates:
            return {
                "ids": [dev_id],
                "status": "ERROR",
                "errorCode": "notSupported",
            }
        for key, val in updates.items():
            if str(key) not in _DETECT_TOGGLE_KEYS or not isinstance(val, bool):
                return {
                    "ids": [dev_id],
                    "status": "ERROR",
                    "errorCode": "notSupported",
                }

        nid = dev_id[len("nest-detect-"):].lower()
        with self._ctx._settings_lock:
            raw = self._api.load_settings_raw(self._ctx.settings_file)
            users = self._api._normalize_users_from_settings(raw)
            detects, cur_entry = self._load_or_find_detect_entry(nid, raw)
            if cur_entry is None:
                return {
                    "ids": [dev_id],
                    "status": "ERROR",
                    "errorCode": "deviceNotFound",
                }

            patch = dict(cur_entry)
            for key, val in updates.items():
                patch[_DETECT_TOGGLE_TO_FIELD[str(key)]] = bool(val)

            updated_entry = self._api.normalize_detect_entry({**patch, "node_id": nid})
            if any(d["node_id"] == nid for d in detects):
                updated_list = [updated_entry if d["node_id"] == nid else d for d in detects]
            else:
                updated_list = detects + [updated_entry]
            self._api.save_settings_with_users(self._ctx.settings_file, users, detects=updated_list)

        return {
            "ids": [dev_id],
            "status": "SUCCESS",
            "states": {
                "online": True,
                "currentToggleSettings": self._detect_toggle_settings(updated_entry),
            },
        }

    def _handle_execute(self, request_id: str, inp_payload: dict[str, Any]) -> dict[str, Any]:
        commands = inp_payload.get("commands") if isinstance(inp_payload.get("commands"), list) else []
        results: list[dict[str, Any]] = []

        for cmd_batch in commands:
            if not isinstance(cmd_batch, dict):
                continue
            devs = cmd_batch.get("devices") if isinstance(cmd_batch.get("devices"), list) else []
            target_ids = [
                str(d.get("id")) for d in devs if isinstance(d, dict) and d.get("id")
            ]
            executions = (
                cmd_batch.get("execution") if isinstance(cmd_batch.get("execution"), list) else []
            )
            for execution in executions:
                if not isinstance(execution, dict):
                    continue
                cmd_name = str(execution.get("command") or "")
                other_ids = [tid for tid in target_ids if tid != "nest-guard"]
                has_guard = "nest-guard" in target_ids

                if cmd_name == "action.devices.commands.ArmDisarm":
                    if has_guard:
                        results.append(self._execute_arm_disarm(execution))
                    if other_ids:
                        results.append(
                            {
                                "ids": other_ids,
                                "status": "ERROR",
                                "errorCode": "functionNotSupported",
                            }
                        )
                elif cmd_name == "action.devices.commands.OnOff":
                    if has_guard:
                        results.append(self._execute_on_off(execution))
                    if other_ids:
                        results.append(
                            {
                                "ids": other_ids,
                                "status": "ERROR",
                                "errorCode": "functionNotSupported",
                            }
                        )
                elif cmd_name == "action.devices.commands.SetModes":
                    if has_guard:
                        results.append(self._execute_guard_set_modes(execution))
                    unknown_ids: list[str] = []
                    for oid in other_ids:
                        if oid.startswith("nest-detect-") and len(oid) > len("nest-detect-"):
                            results.append(self._execute_detect_set_modes(oid, execution))
                        else:
                            unknown_ids.append(oid)
                    if unknown_ids:
                        results.append(
                            {
                                "ids": unknown_ids,
                                "status": "ERROR",
                                "errorCode": "functionNotSupported",
                            }
                        )
                elif cmd_name == "action.devices.commands.SetToggles":
                    if has_guard:
                        results.append(self._execute_guard_set_toggles(execution))
                    unknown_ids = []
                    for oid in other_ids:
                        if oid.startswith("nest-detect-") and len(oid) > len("nest-detect-"):
                            results.append(self._execute_detect_set_toggles(oid, execution))
                        else:
                            unknown_ids.append(oid)
                    if unknown_ids:
                        results.append(
                            {
                                "ids": unknown_ids,
                                "status": "ERROR",
                                "errorCode": "functionNotSupported",
                            }
                        )
                elif target_ids:
                    results.append(
                        {
                            "ids": target_ids,
                            "status": "ERROR",
                            "errorCode": "functionNotSupported",
                        }
                    )

        return {
            "requestId": request_id,
            "payload": {
                "commands": results,
            },
        }
