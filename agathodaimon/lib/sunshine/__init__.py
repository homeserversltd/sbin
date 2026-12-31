"""Sunshine's local HTTPS transport and secret-safe stop intake."""
from __future__ import annotations

import base64
import http.client
import json
import os
import ssl
from dataclasses import replace
from pathlib import Path
from subprocess import DEVNULL, TimeoutExpired
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request, build_opener

from agathodaimon import _envelope
from agathodaimon._nidus import receipt
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.run import run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.receipt_fields import nullable_signal

AUTH_REQUIRED = "sunshine-auth-required"
REQUEST_FAILED = "sunshine-request-failed"
UNREACHABLE = "sunshine-unreachable"
INACTIVE = "sunshine-service-inactive"
_MAX_REPLY = 1024 * 1024


class Refusal(Exception):
    """Only a fixed, public Sunshine signal may be carried here."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _loopback(override):
    if override is None:
        return "https://127.0.0.1:47990"
    try:
        url = urlsplit(override)
        if (url.scheme == "https" and url.hostname in ("127.0.0.1", "localhost")
                and url.username is None and url.password is None
                and url.path in ("", "/") and "?" not in override and "#" not in override
                and (url.port is None or url.port != 0)):
            # localhost is a spelling, not a DNS lookup.
            return f"https://127.0.0.1:{url.port or 47990}"
    except ValueError:
        pass
    raise Refusal(REQUEST_FAILED)


def _username():
    try:
        path = Path(os.environ.get("SUNSHINE_STATE_PATH") or
                    runtime_root() / "home/owner/.config/sunshine/sunshine_state.json")
        state = json.loads(path.read_bytes())
        name = state.get("username") if isinstance(state, dict) else None
        if isinstance(name, str) and name and ":" not in name:
            return name.encode("utf-8")
    except (OSError, ValueError, RecursionError):
        pass
    return b"owner"


class Client:
    def __init__(self, password):
        override = os.environ.get("SUNSHINE_BASE_URL")
        self.base = _loopback(override)
        self.mock = override is not None
        self.active = False
        self.reached = False
        self.password = password
        self._authorization = None
        self._opener = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.password is not None:
            _envelope.wipe_bytes(self.password)
        self._authorization = None
        self._opener = None

    @property
    def running(self):
        return self.active or (self.mock and self.reached)

    def require_running(self):
        try:
            self.active = systemctl(
                "--user", "-M", "owner@", "is-active", "sunshine@screen.service",
                runner=lambda argv: run(
                    argv, timeout=3, stdin=DEVNULL, discard_stdout=True, discard_stderr=True,
                ),
            ).returncode == 0
        except (OSError, TimeoutExpired):
            self.active = False
        if not self.active and not self.mock:
            raise Refusal(INACTIVE)

    def _prepare(self):
        if self.password is None:
            try:
                path = Path(os.environ.get("SUNSHINE_SKELETON_KEY_PATH") or
                            appliance_runtime_path("skeleton"))
                self.password = bytearray(path.read_bytes())
            except (OSError, ValueError):
                raise Refusal(REQUEST_FAILED) from None
            if self.password.endswith(b"\n"):
                self.password.pop()
        if not self.password:
            raise Refusal(AUTH_REQUIRED)
        credential = bytearray(_username() + b":")
        try:
            credential.extend(self.password)
            self._authorization = "Basic " + base64.b64encode(credential).decode("ascii")
        finally:
            _envelope.wipe_bytes(credential)
        context = ssl._create_unverified_context()
        context.keylog_filename = None
        self._opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), _NoRedirect())

    def request(self, endpoint, payload=None):
        if self._opener is None:
            self._prepare()
        headers = {"Authorization": self._authorization, "Accept": "application/json"}
        data = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(payload).encode("utf-8")
        req = Request(self.base + endpoint, data=data, headers=headers)
        try:
            with self._opener.open(req, timeout=5) as reply:
                self.reached = True
                raw = reply.read(_MAX_REPLY + 1)
        except HTTPError as error:
            self.reached = True
            error.close()
            raise Refusal(AUTH_REQUIRED if error.code == 401 else REQUEST_FAILED) from None
        except (URLError, OSError, http.client.HTTPException):
            raise Refusal(UNREACHABLE) from None
        try:
            value = json.loads(raw) if len(raw) <= _MAX_REPLY else None
        except (ValueError, RecursionError):
            value = None
        if not isinstance(value, dict):
            raise Refusal(REQUEST_FAILED)
        return value

    def pending(self):
        return _rows(self.request("/api/pin").get("pairings"), "id")

    def clients(self):
        value = self.request("/api/clients/list")
        if value.get("status") is not True:
            raise Refusal(REQUEST_FAILED)
        return _rows(value.get("named_certs"), "name", "uuid")

    def public(self, value, pin=None):
        """Do not reflect credential bytes even in a declared display field."""
        data = value.encode("utf-8", errors="surrogatepass")
        if (self.password and self.password in data) or (pin and pin in value):
            return ""
        return value


def _rows(value, *fields):
    if not isinstance(value, list):
        raise Refusal(REQUEST_FAILED)
    rows = []
    for item in value:
        if not isinstance(item, dict) or any(not isinstance(item.get(key), str) for key in fields):
            raise Refusal(REQUEST_FAILED)
        rows.append({key: item[key] for key in fields})
    return rows


def accepted(reply, rejected):
    if reply.get("status") is False:
        raise Refusal(rejected)
    if reply.get("status") is not True:
        raise Refusal(REQUEST_FAILED)


def serve(act, fields, defaults, *, takes_pin=False):
    """Read and emit one staff receipt; never carry intake fields out again."""
    result = dict(defaults)
    request = None
    try:
        request = _envelope.read(known_fields=fields, secret=("pin",) if takes_pin else (),
                                 secret_bytes=("password",))
        act(request.payload, request.secret_bytes.get("password"), result)
        signal = "none"
    except Refusal as error:
        signal = str(error)
    except (_envelope.EnvelopeError, OSError, ValueError, RecursionError):
        signal = REQUEST_FAILED
    finally:
        if request is not None:
            for buffer in request.secret_bytes.values():
                _envelope.wipe_bytes(buffer)
    result.update(ok=signal == "none", first_missing_signal=nullable_signal(signal))
    if request is not None:
        result = _envelope.attach(result, replace(request, known_fields=(), secret_fields=("password",)))
    return receipt.emit(result)
