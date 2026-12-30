"""Transport, receipt interpretation and GTK worker dispatch."""
from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone
from http.client import HTTPException
from typing import Any
from agathodaimon._caduceus_socket import open_local_caduceus_connection, request_local_caduceus
from agathodaimon._nidus.path import shelf_version

def _caduceus_url() -> str:
    return os.environ.get("CADUCEUS_URL") or ""


CADUCEUS_URL = _caduceus_url()


def _local_url_override() -> str | None:
    value = CADUCEUS_URL or os.environ.get("CADUCEUS_URL")
    return None if not value or value == "unix:///run/caduceus/staff.sock" else value


def _local_connection(timeout: float = 30):
    return open_local_caduceus_connection(timeout=timeout, url_override=_local_url_override())


def _local_request(path: str, **kwargs):
    return request_local_caduceus(path, url_override=_local_url_override(), **kwargs)


def _staff_envelope(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        'schema': 'caduceus.staff.v1',
        'intent_id': f'agathodaimon-gui-{uuid.uuid4()}',
        'transition': path,
        'version': shelf_version() or 'unknown',
        'timestamp': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    }
    if payload is not None:
        envelope['payload'] = payload
    return envelope


class _HTTPRefusal(RuntimeError):
    """The door returned a 4xx without a usable refusal receipt."""


def _request(path: str, method: str = 'GET', payload: dict[str, Any] | None = None,
             *, headers: dict[str, str] | None = None) -> dict[str, Any]:
    from ._attendance import GATE

    refused = None
    try:
        data = json.dumps(_staff_envelope(path, payload)).encode('utf-8')
        request_headers = {'Content-Type': 'application/json', **GATE.headers(), **(headers or {})}
        status, _, raw = _local_request(path, method=method, body=data, headers=request_headers, timeout=30)
        if 400 <= status < 500:
            refused = f'The system service declined the request (HTTP {status})'
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError('Could not read the system service’s response') from error
        if not isinstance(value, dict):
            raise RuntimeError('The system service returned an invalid response')
        if not 200 <= status < 300 and _receipt_ok(value):
            raise _HTTPRefusal(f'The system service declined the request (HTTP {status})')
        if refused is not None and (_receipt_ok(value) or not _refusal_signal(value)):
            raise RuntimeError(refused)
        return value
    except Exception as error:
        if refused is not None:
            raise _HTTPRefusal(refused) from error
        if isinstance(error, (OSError, HTTPException)):
            raise RuntimeError('The system service is unavailable') from error
        if isinstance(error, RuntimeError):
            raise
        raise RuntimeError('Could not complete the system request') from error


def _direct_request(path: str, method: str = "GET", payload: dict[str, Any] | None = None,
                    timeout: int = 30) -> dict[str, Any]:
    """Call a native service route without a staff envelope."""
    from ._attendance import GATE

    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {**GATE.headers(), **({"Content-Type": "application/json"} if data is not None else {})}
    try:
        status, _, raw = _local_request(path, method=method, body=data, headers=headers, timeout=timeout)
        if status >= 300 and method == "GET":
            raise RuntimeError("The system service could not read these settings")
        value = json.loads(raw)
    except (OSError, HTTPException, ValueError, UnicodeDecodeError) as error:
        raise RuntimeError("Could not get a readable response from the system service") from error
    if not isinstance(value, dict):
        raise RuntimeError("The system service returned an invalid response")
    return value


def _read_gate_status(timeout: int = 30) -> dict[str, Any]:
    """Prefer the named status door, preserving the old read on failure."""
    try:
        gate = _direct_request(
            "/api/v1/appliance/exousia-attendance/status-vault-unlock-and-pin-required-in-one-read",
            method="POST", timeout=timeout,
        )
        if (isinstance(gate, dict) and gate.get("ok") is True
                and isinstance(gate.get("vault"), dict)
                and isinstance(gate["vault"].get("unlock_required"), bool)
                and isinstance(gate.get("pin"), dict)
                and isinstance(gate["pin"].get("pin_required"), bool)):
            return gate
    except RuntimeError:
        pass
    return _direct_request("/api/v1/access/gate", timeout=timeout)


_DOOR_LIST = "/api/v1/appliance/caduceus-doors/read-the-door-route-list-of-the-active-profile"
_SETTINGS_TIMEOUTS = {"display": 180}


def _settings_request(path: str, payload: dict[str, Any], timeout: float = 30) -> dict[str, Any]:
    """Ask a named door with its fields, retaining HTTP refusal semantics."""
    from ._attendance import GATE

    refused = None
    try:
        data = json.dumps(payload).encode('utf-8')
        request_headers = {'Content-Type': 'application/json', **GATE.headers()}
        status, _, raw = _local_request(path, method='POST', body=data, headers=request_headers, timeout=timeout)
        if 400 <= status < 500:
            refused = f'The system service declined the request (HTTP {status})'
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError('Could not read the system service’s response') from error
        if not isinstance(value, dict):
            raise RuntimeError('The system service returned an invalid response')
        if not 200 <= status < 300 and value.get('ok') is True:
            raise _HTTPRefusal(f'The system service declined the request (HTTP {status})')
        if refused is not None and (_receipt_ok(value) or not _refusal_signal(value)):
            raise RuntimeError(refused)
        return value
    except _HTTPRefusal:
        raise
    except Exception as error:
        if refused is not None:
            raise _HTTPRefusal(refused) from error
        if isinstance(error, (OSError, HTTPException)):
            raise RuntimeError('The system service is unavailable') from error
        if isinstance(error, RuntimeError):
            raise
        raise RuntimeError('Could not complete the system request') from error


def _read_settings(family: str, required_route: str | None = None) -> dict[str, Any]:
    path = f'/api/v1/settings/{family}'
    if required_route is not None:
        try:
            doors = _settings_request(_DOOR_LIST, {})
        except RuntimeError as error:
            raise RuntimeError("Could not check which settings this device supports") from error
        routes = doors.get('routes')
        if not isinstance(routes, list) or required_route not in routes:
            raise RuntimeError("These settings are not available on this device")
    return _settings_request(f'{path}/read', {}, timeout=_SETTINGS_TIMEOUTS.get(family, 30))


def _write_settings(family: str, field: str, value: Any, door: str | None = None,
                    mutation_method: str = 'PATCH', *, action: bool = False) -> dict[str, Any]:
    path = f'/api/v1/settings/{family}'
    return _settings_request(door if door is not None else f'{path}/set',
                             {} if door is not None and action else {field: value},
                             timeout=_SETTINGS_TIMEOUTS.get(family, 30))


def _signal(receipt: dict[str, Any]) -> str:
    value = receipt.get("firstMissingSignal", receipt.get("first_missing_signal", ""))
    return value if isinstance(value, str) and value != "none" else ""


# A door verdict rides beside the stop's receipt.
def _refusal_signal(receipt: dict[str, Any]) -> str:
    value = receipt.get("doorSignal")
    return value if isinstance(value, str) and value and value != "none" else _signal(receipt)


def _receipt_ok(receipt: dict[str, Any]) -> bool:
    return receipt.get("ok") is True and receipt.get("doorSignal", "none") == "none"

def _background(GLib: Any, work: Any, finish: Any) -> None:
    """Give the GTK thread one completion even when the worker cannot start."""
    def run() -> None:
        result, signal = None, "settings-request-failed"
        try:
            result, signal = work(), None
        except RuntimeError as error:
            signal = str(error) or signal
        except Exception:
            pass
        finally:
            GLib.idle_add(finish, result, signal)

    try:
        threading.Thread(target=run, daemon=True).start()
    except Exception:
        # Queue this too: a slider records its in-flight state after dispatch.
        GLib.idle_add(finish, None, "settings-worker-start-failed")
