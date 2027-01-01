"""Shared request, custody and receipt machinery for Transmission key stops."""
from __future__ import annotations

import dataclasses
import json
import os
import stat
from collections.abc import Mapping
from typing import Any

from agathodaimon import _envelope
from agathodaimon._nidus.unit import systemctl
from agathodaimon.lib.keyman_export.index import _mount_rows
from agathodaimon.transmission import runtime as rt
from agathodaimon._nidus.receipt_fields import nullable_signal, receipt_signal


LEGACY_BAND = "transmission/keys"
_KEY_DIRECTORY = "/vault/.keys"
# The legacy alias still selects an act; fixed stops accept these same
# fields for compatibility but never select an act from any of them.
_KNOWN_FIELDS = (
    "action", "op", "operation", "verb", "service", "username", "password", "args",
)
_UNREAD = object()



def _receipt(action: str | None, service: str | None = None) -> dict[str, Any]:
    return {
        "ok": False,
        "action": action,
        "service": service,
        "services": None,
        "keys": None,
        "keyChanged": None,
        "lengths": None,
        "restart": {
            "unit": rt.NATIVE_UNIT,
            "stateBefore": None,
            "attempted": False,
            "outcome": "not-requested",
        },
        "onness": None,
        "first_missing_signal": "transmission-keys-incomplete",
        "steps": [],
    }



def _step(receipt: dict[str, Any], name: str, observed: Any, could_change: Any,
          attempt: Any, final_state: Any) -> dict[str, Any]:
    value = {
        "step": name,
        "observed": observed,
        "could-change": could_change,
        "attempt": attempt,
        "finalState": final_state,
    }
    receipt["steps"].append(value)
    return value



def _fail(receipt: dict[str, Any], signal: str) -> dict[str, Any]:
    receipt["ok"] = False
    receipt["first_missing_signal"] = nullable_signal(signal)
    return receipt



def _vault_mount_proven() -> bool:
    try:
        rows = _mount_rows()
        return rows is not None and any(row[1] == "/vault" for row in rows)
    except Exception:
        return False



def _signal(failure: BaseException, fallback: str) -> str:
    candidate = getattr(failure, "signal_name", None)
    if (isinstance(candidate, str) and candidate.startswith("transmission-")
            and candidate.replace("-", "").isalnum()):
        return candidate
    return fallback



def _raw_request(request: Any) -> Mapping[str, Any] | None:
    value = getattr(request, "value", request)
    return value if isinstance(value, Mapping) else None



def _field(request: Any, name: str) -> tuple[bool, Any]:
    raw = _raw_request(request)
    if raw is None:
        return False, None
    payload = raw.get("payload")
    for container in (payload, raw):
        if isinstance(container, Mapping) and name in container:
            return True, container[name]
    return False, None



def _sanitize_request(request: Any) -> Any:
    if request is None:
        return None
    raw = _raw_request(request)
    if raw is None:
        return None
    clean = _envelope.redact(dict(raw), names=("username", "password"))
    selected = getattr(request, "payload", {})
    clean_selected = _envelope.redact(
        dict(selected) if isinstance(selected, Mapping) else {},
        names=("username", "password"),
    )
    raw_envelope = json.dumps(clean, separators=(",", ":"), ensure_ascii=True)
    if dataclasses.is_dataclass(request):
        return dataclasses.replace(
            request, value=clean, payload=clean_selected, raw_envelope=raw_envelope,
        )
    return None



def _service_names() -> tuple[list[str], list[str]]:
    providers, _default = rt._provider_metadata()
    names = list(providers) + ["transmission"]
    return list(providers), names



def _key_directory_fd() -> int:
    try:
        return rt._open_absolute_dir(_KEY_DIRECTORY)
    except FileNotFoundError:
        raise
    except PermissionError:
        if os.geteuid() != 0 and rt._scratch_root() is None:
            raise rt.TransmissionError("transmission-root-required", "key-presence") from None
        raise rt.TransmissionError("transmission-key-presence-unobservable", "key-presence") from None
    except OSError:
        raise rt.TransmissionError("transmission-key-path-unsafe", "key-presence") from None



def _observe_key_map(receipt: dict[str, Any], names: list[str]) -> dict[str, str]:
    if os.geteuid() != 0 and rt._scratch_root() is None:
        raise rt.TransmissionError("transmission-root-required", "key-presence")
    try:
        directory_fd = _key_directory_fd()
    except FileNotFoundError:
        result = {name: "absent" for name in names}
        receipt["keys"] = result
        return result
    result: dict[str, str] = {}
    try:
        for name in names:
            filename = name + ".key"
            try:
                info = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                result[name] = "absent"
                receipt["keys"] = result
                continue
            except PermissionError:
                receipt["keys"] = result or None
                if os.geteuid() != 0 and rt._scratch_root() is None:
                    raise rt.TransmissionError("transmission-root-required", "key-presence") from None
                raise rt.TransmissionError("transmission-key-presence-unobservable", "key-presence") from None
            except OSError:
                receipt["keys"] = result or None
                raise rt.TransmissionError("transmission-key-presence-unobservable", "key-presence") from None
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
                receipt["keys"] = result or None
                raise rt.TransmissionError("transmission-key-file-unsafe", "key-presence")
            result[name] = "present"
            receipt["keys"] = result
        return result
    finally:
        os.close(directory_fd)



def _credential_lengths(service: str) -> tuple[int, int]:
    username = None
    password = None
    try:
        with rt.exported_credentials(service) as credentials:
            username, password = credentials
            return len(username.encode("utf-8")), len(password.encode("utf-8"))
    finally:
        username = None
        password = None



def _stat_one_key(service: str) -> str:
    if os.geteuid() != 0 and rt._scratch_root() is None:
        raise rt.TransmissionError("transmission-root-required", "key-presence")
    try:
        directory_fd = _key_directory_fd()
    except FileNotFoundError:
        return "absent"
    try:
        try:
            info = os.stat(service + ".key", dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return "absent"
        except PermissionError:
            if os.geteuid() != 0 and rt._scratch_root() is None:
                raise rt.TransmissionError("transmission-root-required", "key-presence") from None
            raise rt.TransmissionError("transmission-key-presence-unobservable", "key-presence") from None
        except OSError:
            raise rt.TransmissionError("transmission-key-presence-unobservable", "key-presence") from None
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
            raise rt.TransmissionError("transmission-key-file-unsafe", "key-presence")
        return "present"
    finally:
        os.close(directory_fd)



def _create_and_readback(receipt: dict[str, Any], service: str,
                         username_buffer: bytearray, password_buffer: bytearray) -> bool:
    expected_username_length = len(username_buffer)
    expected_password_length = len(password_buffer)
    payload = bytearray()
    process_result = None
    command_step = _step(
        receipt, "key-create", {"service": service}, ["key:" + service],
        "native-keyman-newkey-stdin", {"outcome": "not-attempted"},
    )
    command_signal = None
    command_succeeded = False
    try:
        if any(byte in b'"\r\n\0' for buffer in (username_buffer, password_buffer) for byte in buffer):
            _fail(receipt, "transmission-key-create-failed")
            return False
        payload.extend(b'username="')
        payload.extend(username_buffer)
        payload.extend(b'"\npassword="')
        payload.extend(password_buffer)
        payload.extend(b'"\n')
        command_step["finalState"] = {"outcome": "attempted"}
        try:
            from agathodaimon.lib.keyman_custody import call as custody_call
            process_result = custody_call("newkey", rt.run,
                [rt.KEYMAN, "newkey", "--stdin", "--replace", service],
                input_data=payload, step="key-create", deed_target=service,
            )
            return_code = process_result.returncode
            command_succeeded = return_code == 0
            command_step["finalState"] = {
                "outcome": "completed", "returnCode": return_code,
                "commandSucceeded": command_succeeded,
            }
            if not command_succeeded:
                command_signal = "transmission-key-create-failed"
        except rt.TransmissionError as failure:
            command_signal = _signal(failure, "transmission-key-create-failed")
            command_step["finalState"] = {"outcome": "unobserved"}
        except Exception:
            command_signal = "transmission-key-create-failed"
            command_step["finalState"] = {"outcome": "unobserved"}
        finally:
            if process_result is not None:
                process_result.stdout = b""
                process_result.stderr = b""
                process_result = None

        presence_step = _step(
            receipt, "key-presence-readback", {"service": service}, False,
            "no-follow-stat-key-file", {"presence": None},
        )
        try:
            presence = _stat_one_key(service)
            receipt["keys"] = {service: presence}
            presence_step["observed"] = {"presence": presence}
            presence_step["finalState"] = {"presence": presence}
        except rt.TransmissionError as failure:
            receipt["keys"] = None
            presence_step["finalState"] = {"presence": None}
            if command_signal is None:
                command_signal = _signal(failure, "transmission-key-presence-unobservable")
            presence = None
        except Exception:
            receipt["keys"] = None
            presence_step["finalState"] = {"presence": None}
            if command_signal is None:
                command_signal = "transmission-key-presence-unobservable"
            presence = None

        lengths_match = False
        if presence == "present":
            length_step = _step(
                receipt, "credential-length-readback", {"service": service}, False,
                "export-credential-lengths-only", {"credentialLengths": None, "match": False},
            )
            try:
                username_length, password_length = _credential_lengths(service)
                lengths = {"username": username_length, "password": password_length}
                receipt["lengths"] = lengths
                lengths_match = (
                    username_length == expected_username_length
                    and password_length == expected_password_length
                )
                length_step["observed"] = {"credentialLengths": lengths}
                length_step["finalState"] = {
                    "credentialLengths": lengths, "match": lengths_match,
                }
                if not lengths_match and command_signal is None:
                    command_signal = "transmission-key-readback-length-mismatch"
            except rt.TransmissionError as failure:
                length_step["finalState"] = {"credentialLengths": None, "match": False}
                if command_signal is None:
                    command_signal = _signal(failure, "transmission-key-readback-failed")
            except Exception:
                length_step["finalState"] = {"credentialLengths": None, "match": False}
                if command_signal is None:
                    command_signal = "transmission-key-readback-failed"

        if command_succeeded and presence == "present" and lengths_match:
            receipt["keyChanged"] = True
        if command_signal is not None:
            _fail(receipt, command_signal)
            return False
        if presence != "present":
            _fail(receipt, "transmission-key-readback-absent")
            return False
        if not lengths_match:
            _fail(receipt, "transmission-key-readback-length-mismatch")
            return False
        return True
    finally:
        if process_result is not None:
            process_result.stdout = b""
            process_result.stderr = b""
            process_result = None
        for buffer in (username_buffer, password_buffer, payload):
            buffer[:] = b"\x00" * len(buffer)



def _read_native_unit_state(receipt: dict[str, Any], *, step: str) -> str | None:
    unit_step = _step(
        receipt, "native-unit-state-readback", {"unit": rt.NATIVE_UNIT}, False,
        "read-native-unit-state", {"state": None},
    )
    try:
        unit_state = rt.unit_state(rt.NATIVE_UNIT, step=step)
    except rt.TransmissionError as failure:
        _fail(receipt, _signal(failure, "transmission-unit-state-unreadable"))
        return None
    except Exception:
        _fail(receipt, "transmission-unit-state-unreadable")
        return None
    receipt["restart"]["stateBefore"] = unit_state
    unit_step["observed"] = {"state": unit_state}
    unit_step["finalState"] = {"state": unit_state}
    return unit_state



def _restart_native_if_active(receipt: dict[str, Any], unit_state: str,
                              *, step: str) -> dict[str, Any]:
    if unit_state not in {"active", "reloading"}:
        receipt["restart"]["outcome"] = "not-active"
        receipt["ok"] = True
        receipt["first_missing_signal"] = None
        return receipt

    receipt["restart"]["attempted"] = True
    restart_step = _step(
        receipt, "native-unit-restart", {"stateBefore": unit_state},
        [rt.NATIVE_UNIT + " process"], "systemctl-restart-native-unit",
        {"outcome": "attempted"},
    )
    process_result = None
    try:
        process_result = systemctl(
            "restart", rt.NATIVE_UNIT,
            runner=lambda argv: rt.run(["/usr/bin/systemctl", *argv[1:]], timeout=180, step=step),
        )
        return_code = process_result.returncode
        if return_code != 0:
            receipt["restart"]["outcome"] = "failed"
            restart_step["finalState"] = {
                "outcome": "failed", "returnCode": return_code,
            }
            return _fail(receipt, "transmission-native-unit-restart-failed")
        receipt["restart"]["outcome"] = "succeeded"
        restart_step["finalState"] = {"outcome": "succeeded", "returnCode": return_code}
    except rt.TransmissionError as failure:
        receipt["restart"]["outcome"] = "unobserved"
        restart_step["finalState"] = {"outcome": "unobserved"}
        return _fail(receipt, _signal(failure, "transmission-native-unit-restart-failed"))
    except Exception:
        receipt["restart"]["outcome"] = "unobserved"
        restart_step["finalState"] = {"outcome": "unobserved"}
        return _fail(receipt, "transmission-native-unit-restart-failed")
    finally:
        if process_result is not None:
            process_result.stdout = b""
            process_result.stderr = b""

    onness_step = _step(
        receipt, "native-unit-onness-readback", {"unit": rt.NATIVE_UNIT}, False,
        "provider-bound-status-readback", {"on": None, "first_missing_signal": None},
    )
    try:
        provider = rt.provider_bound_to_unit(rt.NATIVE_UNIT)
        provider_names, _default = rt._provider_metadata()
        status = rt.status_read(provider, provider_names)
        onness = {
            "provider": provider,
            "ok": status.get("ok") is True,
            "on": status.get("on") is True,
            "first_missing_signal": receipt_signal(status),
            "conditions": status.get("conditions"),
        }
        receipt["onness"] = onness
        onness_step["observed"] = {
            "on": onness["on"], "first_missing_signal": nullable_signal(onness["first_missing_signal"]),
        }
        onness_step["finalState"] = {
            "on": onness["on"], "first_missing_signal": nullable_signal(onness["first_missing_signal"]),
        }
        if onness["ok"] and onness["on"]:
            receipt["ok"] = True
            receipt["first_missing_signal"] = None
            return receipt
        signal = onness["first_missing_signal"]
        if not isinstance(signal, str) or not signal or signal == "none":
            signal = "transmission-onness-not-established"
        return _fail(receipt, signal)
    except rt.TransmissionError as failure:
        signal = _signal(failure, "transmission-onness-readback-failed")
        onness_step["finalState"] = {"on": None, "first_missing_signal": nullable_signal(signal)}
        return _fail(receipt, signal)
    except Exception:
        onness_step["finalState"] = {"on": None, "first_missing_signal": "transmission-onness-readback-failed"}
        return _fail(receipt, "transmission-onness-readback-failed")



def _read_request():
    return rt.read_request(known_fields=_KNOWN_FIELDS, declared_flags=())


def _request_failure(action, failure):
    fallback = "transmission-keys-request-failed"
    signal = _signal(failure, fallback) if isinstance(failure, rt.TransmissionError) else fallback
    return _fail(_receipt(action), signal)


def _run_key_action(action, operation, *, band, stamp_band, request=_UNREAD, fields=()):
    clean_request = None
    arguments = ()
    try:
        if request is _UNREAD:
            request = _read_request()
        arguments = tuple(_field(request, name) for name in fields)
        clean_request = _sanitize_request(request)
        request = None
        receipt = operation(*arguments)
    except Exception as failure:
        # The original request must never reach finish(), even when scrubbing fails.
        if request is not _UNREAD and request is not None:
            try:
                clean_request = _sanitize_request(request)
            except Exception:
                clean_request = None
        receipt = _request_failure(action, failure)
    finally:
        arguments = ()
        request = None
    return rt.print_receipt(
        rt.finish(receipt, clean_request, successful_read=action == "status" and receipt.get("ok") is True),
        band, stamp_band=stamp_band,
    )
