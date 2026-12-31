"""Transmission receipts, provider state, and status projection."""
from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
from datetime import datetime
from typing import Any, Mapping

from agathodaimon._envelope import attach as attach_envelope

from ._runtime_core import (
    HOLD_UNIT,
    _IFACE_RE,
    NATIVE_UNIT,
    now_utc,
    NS_VETH,
    read_regular,
    safe_unlink,
    _scratch_root,
    STATE_DIR,
    TransmissionError,
    VPN_NAMESPACE,
    write_atomic,
)
from ._runtime_provider import (
    portal_port,
    _provider_band_metadata,
    provider_face,
    _provider_metadata,
    _PROVIDER_RE,
    resolve_vpn,
    _safe_diagnostic,
)
from ._runtime_namespace import (
    link_up,
    namespace_names,
)
from ._runtime_daemon import (
    unit_active,
    unit_state,
)
from agathodaimon._nidus.receipt_fields import nullable_signal, receipt_signal

_MAX_RECEIPT_STEPS = 32
_CALL_STARTED = time.monotonic()


def _stamp(receipt: dict[str, Any], step: str, observed: Any, could_change: Any,
           attempt: Any, final_state: Any) -> None:
    value = {
        "step": step,
        "observed": observed,
        "could-change": could_change,
        "attempt": attempt,
        "finalState": final_state,
    }
    steps = receipt.setdefault("steps", [])
    if not isinstance(steps, list):
        receipt["steps"] = [value]
        return
    for index, existing in enumerate(steps):
        if isinstance(existing, Mapping) and existing.get("step") == step:
            steps[index] = value
            return
    if len(steps) >= _MAX_RECEIPT_STEPS:
        steps[-1] = value
    else:
        steps.append(value)


def receipt(provider: str | None = None) -> dict[str, Any]:
    return {
        "ok": False,
        "first_missing_signal": "transmission-not-complete",
        "provider": provider,
        "steps": [],
    }


def finish(receipt_value: dict[str, Any], request: Any | None = None,
           *, successful_read: bool = False) -> dict[str, Any]:
    if request is None:
        return receipt_value
    if successful_read and receipt_value.get("ok") is True:
        attach_value = dict(receipt_value)
        attach_value["first_missing_signal"] = None
        result = attach_envelope(attach_value, request)
        if isinstance(result, dict):
            result.update(receipt_value)
            if "first_missing_signal" not in receipt_value:
                result.pop("first_missing_signal", None)
        return result
    return attach_envelope(receipt_value, request)


def _journal_stdout() -> bool:
    stream = os.environ.get("JOURNAL_STREAM")
    if not isinstance(stream, str):
        return False
    try:
        device, inode = (int(value, 10) for value in stream.split(":", 1))
        stdout = os.fstat(sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        return False
    return stdout.st_dev == device and stdout.st_ino == inode


def _log_token(value: Any, maximum: int = 80) -> str | None:
    if not isinstance(value, str):
        return None
    clean = re.sub(r"[^A-Za-z0-9_.:/-]", "_", value)[:maximum]
    return clean or None


def print_receipt(value: dict[str, Any], band: str, *, stamp_band: bool = False) -> int:
    if _journal_stdout():
        if band in {
            "transmission/status", "transmission/vpn",
            "network/transmission-vpn-tunnel/status-the-five-onness-conditions-of-the-transmission-vpn-tunnel",
        }:
            return 0 if value.get("ok") is True else 1
        steps = value.get("steps")
        latest = steps[-1] if isinstance(steps, list) and steps else {}
        if not isinstance(latest, Mapping):
            latest = {}
        line = {
            "kind": "transmission",
            "verb": band.rsplit("/", 1)[-1],
            "target": "transmission",
            "outcome": "ok" if value.get("ok") is True else "failed",
            "durationMs": max(0, int((time.monotonic() - _CALL_STARTED) * 1000)),
        }
        for key in ("provider", "protocol"):
            token = _log_token(value.get(key))
            if token is not None:
                line[key] = token
        step = _log_token(value.get("failedRung") or value.get("failedStep") or latest.get("step"))
        signal_name = _log_token(receipt_signal(value))
        if step:
            line["step"] = step
        if signal_name and signal_name != "none":
            line["signal"] = signal_name
        call = _log_token(value.get("call"), 64)
        if call:
            line["call"] = call
        curl_error = _safe_diagnostic(value.get("curlError"))
        if curl_error:
            line["curlError"] = curl_error[:96]
        if value.get("ok") is not True:
            for key in ("tunnelDiagnostic", "wgError"):
                diagnostic = _safe_diagnostic(value.get(key))
                if diagnostic:
                    line[key] = diagnostic.encode("utf-8")[:160].decode("utf-8", "ignore")
        encoded = json.dumps(line, sort_keys=True, separators=(",", ":"))
        if len(encoded.encode("utf-8")) >= 1024:
            compact = {"kind": "transmission", "target": "transmission", "outcome": "failed"}
            for key in ("signal", "call", "tunnelDiagnostic", "wgError"):
                if key in line:
                    compact[key] = line[key]
            encoded = json.dumps(compact, sort_keys=True, separators=(",", ":"))
        print(encoded, flush=True)
    else:
        if stamp_band:
            from agathodaimon._nidus.receipt import stamp_receipt

            value = stamp_receipt(value, band)
        print(json.dumps(value, sort_keys=True, separators=(",", ":")), flush=True)
    return 0 if value.get("ok") is True else 1


def _timestamp_seconds(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError):
        return None


def write_provider_state(provider: str, forward: Mapping[str, Any], tunnel_interface: str,
                         *, protocol: str = "openvpn", peer_port_applied: bool = False,
                         peer_port_readback: int | None = None,
                         peer_port_readback_at: str | None = None,
                         rpc_port: int | None = None, bound_at: str | None = None) -> tuple[int, int]:
    port = forward.get("port")
    interval = forward.get("keepaliveInterval")
    if (isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535
            or isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0
            or not isinstance(protocol, str) or not _PROVIDER_RE.fullmatch(protocol)
            or not isinstance(tunnel_interface, str) or not _IFACE_RE.fullmatch(tunnel_interface)
            or isinstance(peer_port_readback, bool)
            or (peer_port_readback is not None
                and (not isinstance(peer_port_readback, int) or not 1 <= peer_port_readback <= 65535))
            or (peer_port_readback is not None
                and (_timestamp_seconds(peer_port_readback_at) is None))
            or (rpc_port is not None and (isinstance(rpc_port, bool) or not isinstance(rpc_port, int)
                                          or not 1 <= rpc_port <= 65535))):
        raise TransmissionError("transmission-forward-state-invalid", "forward-state-write")
    state = {
        "provider": provider,
        "protocol": protocol,
        "boundAt": bound_at or now_utc(),
        "keepaliveInterval": interval,
        "forwardPort": port,
        "tunnelInterface": tunnel_interface,
        "peerPortApplied": bool(peer_port_applied and peer_port_readback is not None),
        "peerPortReadback": peer_port_readback,
        "peerPortReadbackAt": peer_port_readback_at if peer_port_readback is not None else None,
        "rpcPort": rpc_port,
    }
    path = f"{STATE_DIR}/{provider}.json"
    try:
        return write_atomic(path, json.dumps(state, sort_keys=True, separators=(",", ":")).encode(), 0o600)
    except (OSError, TransmissionError):
        raise TransmissionError("transmission-forward-state-write-failed", "forward-state-write") from None


def remove_provider_state(provider: str, identity: tuple[int, int] | None = None) -> bool:
    return safe_unlink(f"{STATE_DIR}/{provider}.json", identity)


def read_provider_state(provider: str) -> dict[str, Any] | None:
    path = f"{STATE_DIR}/{provider}.json"
    try:
        raw, metadata = read_regular(path, 65536)
    except FileNotFoundError:
        return None
    except OSError:
        raise TransmissionError("transmission-forward-state-read-failed", "forward-state-readback") from None
    if stat.S_IMODE(metadata.st_mode) != 0o600 or (_scratch_root() is None and metadata.st_uid != 0):
        raise TransmissionError("transmission-forward-state-permissions-invalid", "forward-state-readback")
    try:
        state = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-forward-state-invalid", "forward-state-readback") from None
    if not isinstance(state, dict) or state.get("provider") != provider:
        raise TransmissionError("transmission-forward-state-invalid", "forward-state-readback")
    return state


def state_is_fresh(state: Mapping[str, Any] | None) -> bool:
    if state is None:
        return False
    bound = _timestamp_seconds(state.get("boundAt"))
    interval = state.get("keepaliveInterval")
    if bound is None or isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
        raise TransmissionError("transmission-forward-state-invalid", "forward-state-readback")
    age = time.time() - bound
    return 0 <= age < interval


def peer_readback_is_fresh(state: Mapping[str, Any] | None,
                           configured_rpc_port: int | None = None) -> bool:
    if state is None:
        return False
    value = state.get("peerPortReadback")
    timestamp = _timestamp_seconds(state.get("peerPortReadbackAt"))
    interval = state.get("keepaliveInterval")
    state_rpc = state.get("rpcPort")
    if (isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535
            or timestamp is None or isinstance(interval, bool) or not isinstance(interval, int)
            or interval <= 0 or isinstance(state_rpc, bool) or not isinstance(state_rpc, int)
            or (configured_rpc_port is not None and state_rpc != configured_rpc_port)):
        return False
    age = time.time() - timestamp
    return 0 <= age < interval


def _status_unit_read(unit: str) -> tuple[bool, bool]:
    """Return (readable, active), treating a known inactive/unloaded unit as off."""
    try:
        return True, unit_active(unit)
    except TransmissionError:
        raise


def _freshness_deadline(timestamp: str, interval: int) -> float | int:
    bound = _timestamp_seconds(timestamp)
    try:
        return bound + interval
    except OverflowError:
        # For an astronomical interval, preserve whole Unix seconds as an
        # integer; round down rather than delay a wake.  Keep the value within
        # the interpreter's existing JSON integer-serialization limit.
        deadline = bound.__floor__() + interval
        digit_limit = sys.get_int_max_str_digits()
        if digit_limit:
            deadline = min(deadline, 10 ** digit_limit - 1)
        return deadline


def status_read(provider: str, provider_names: list[str],
                options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ok": False,
        "on": False,
        "provider": provider,
        "protocol": None,
        "tunnelInterface": None,
        "conditions": {"namespace": False, "tunnel": False, "forward": False, "daemon": False, "peerPort": False},
        "forwardPort": None,
        "peerPort": None,
        "rpcPort": None,
        "freshUntil": None,
        "first_missing_signal": None,
        "steps": [],
    }
    try:
        providers, _default = _provider_metadata()
        if provider not in providers or provider not in provider_names:
            raise TransmissionError("provider-unknown", "provider-resolution", {"providers": providers})
        selected = dict(options or resolve_vpn({"provider": provider})[0])
        selected["provider"] = provider
        names = namespace_names()
        namespace_present = VPN_NAMESPACE in names
        namespace_ok = namespace_present and link_up(VPN_NAMESPACE, NS_VETH)
        result["conditions"]["namespace"] = namespace_ok
        _stamp(result, "namespace", {"present": namespace_present}, False, "read-only",
               {"present": namespace_present, "veth1Up": namespace_ok})

        state = read_provider_state(provider)
        protocol = state.get("protocol") if state is not None else selected.get("protocol")
        band = _provider_band_metadata(provider)
        if not isinstance(protocol, str) or protocol not in band["protocols"]:
            protocol = selected.get("protocol")
        if not isinstance(protocol, str) or protocol not in band["protocols"]:
            raise TransmissionError("transmission-vpn-protocol-unknown", "tunnel-readback")
        result["protocol"] = protocol
        face = provider_face(provider)
        protocol_face = face.select_protocol(protocol)
        tunnel_interface = state.get("tunnelInterface") if state is not None else None
        if not isinstance(tunnel_interface, str) or not _IFACE_RE.fullmatch(tunnel_interface):
            tunnel_interface = None
        result["tunnelInterface"] = tunnel_interface
        tunnel_ok = (namespace_present and tunnel_interface is not None
                     and link_up(VPN_NAMESPACE, tunnel_interface))
        result["conditions"]["tunnel"] = tunnel_ok
        _stamp(result, "tunnel", {"interface": tunnel_interface, "namespacePresent": namespace_present,
                                   "protocol": protocol}, False, "read-only", {"up": tunnel_ok})
        del protocol_face

        hold_unit = HOLD_UNIT.format(provider)
        hold_state = unit_state(hold_unit, step="hold-unit-readback")
        hold_active = hold_state in {"active", "reloading"}
        forward_ok = hold_active and state_is_fresh(state)
        if state is not None:
            forward_port = state.get("forwardPort")
            if isinstance(forward_port, int) and not isinstance(forward_port, bool) and 1 <= forward_port <= 65535:
                result["forwardPort"] = forward_port
        result["conditions"]["forward"] = forward_ok
        if forward_ok:
            result["freshUntil"] = _freshness_deadline(state["boundAt"], state["keepaliveInterval"])
        _stamp(result, "forward", {"holdState": hold_state, "statePresent": state is not None}, False,
               "read-only", {"fresh": forward_ok, "forwardPort": result["forwardPort"]})

        daemon_state = unit_state(NATIVE_UNIT, step="daemon-unit-readback")
        daemon_active = daemon_state in {"active", "reloading"}
        result["conditions"]["daemon"] = daemon_active
        _stamp(result, "daemon", {"unit": NATIVE_UNIT, "state": daemon_state}, False,
               "read-only", {"active": daemon_active})
        if namespace_present or daemon_active:
            result["rpcPort"] = portal_port()
        if state is not None:
            readback = state.get("peerPortReadback")
            if isinstance(readback, int) and not isinstance(readback, bool):
                result["peerPort"] = readback
        peer_ok = (
            daemon_active and result["forwardPort"] is not None
            and result["peerPort"] == result["forwardPort"] and forward_ok
            and peer_readback_is_fresh(state, result["rpcPort"])
        )
        result["conditions"]["peerPort"] = peer_ok
        if peer_ok:
            peer_deadline = _freshness_deadline(state["peerPortReadbackAt"], state["keepaliveInterval"])
            result["freshUntil"] = min(result["freshUntil"], peer_deadline)
        _stamp(result, "peerPort", {
            "peerPort": result["peerPort"], "forwardPort": result["forwardPort"],
            "configuredRpcPort": result["rpcPort"],
            "readbackAt": state.get("peerPortReadbackAt") if state is not None else None,
        }, False, "read-recorded-readback-only", {"matches": peer_ok})
        conditions = result["conditions"]
        result["on"] = all(conditions.values())
        result["ok"] = True
        result["first_missing_signal"] = nullable_signal(next(
            (name for name in ("namespace", "tunnel", "forward", "daemon", "peerPort")
             if conditions[name] is not True),
            "none",
        ))
    except TransmissionError as failure:
        result["ok"] = False
        result["first_missing_signal"] = nullable_signal(failure.signal_name)
        result["failedStep"] = failure.step
        if failure.detail:
            result.update(failure.detail)
    if result["freshUntil"] is not None:
        result["freshUntil"] = max(result["freshUntil"], time.time())
    return result


def failure_receipt(failure: Exception, provider: str | None = None) -> dict[str, Any]:
    value = receipt(provider)
    if isinstance(failure, TransmissionError):
        value["first_missing_signal"] = nullable_signal(failure.signal_name)
        value["failedRung"] = "request"
        value["failedCommandError"] = {"signal": failure.signal_name, "step": failure.step}
        if failure.detail:
            value.update(failure.detail)
    else:
        value["first_missing_signal"] = "transmission-request-invalid"
        value["failedRung"] = "request"
        value["failedCommandError"] = {"signal": "transmission-request-invalid", "step": "request"}
    value["ok"] = False
    return value
