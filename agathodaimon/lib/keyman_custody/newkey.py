"""Keyman newkey custody, independent of process-level CLI streams."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import threading
import time
from typing import Any, NamedTuple

from agathodaimon._deed import send
from agathodaimon._nidus.run import popen as nidus_popen
from .common import BACKEND, MAX_OUTPUT, PREFIX, _collect_secret_values, _scrub
from .custody import call
from agathodaimon._nidus.receipt_fields import nullable_signal, receipt_member, receipt_signal

_MAX_SERVICE_NAME = 238
_MAX_FIELD_VALUE = 511
_READ_CHUNK = 4096
_TIMEOUT_SECONDS = 30


class RequestError(ValueError):
    def __init__(self, signal_name: str):
        super().__init__(signal_name)
        self.signal = signal_name


def _receipt(
    signal_name: str,
    *,
    mutation: bool | None,
    secrets: set[str],
    dispatched: bool = False,
    service: str | None = None,
    username: str | None = None,
    replace: bool | None = None,
    backend_receipt: Any = None,
) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "ok": signal_name == "none",
        "first_missing_signal": nullable_signal(signal_name),
        "mutation_performed": mutation,
        "backend": BACKEND,
        "operation": "newkey",
        "service": _scrub(service, secrets),
        "username": _scrub(username, secrets),
        "replace": replace,
        "observed": None,
        "could-change": ["newkey"],
        "attempt": {"dispatched": dispatched},
        "final": (
            {"ok": False, "state": "unknown", "signal": signal_name}
            if dispatched and signal_name != "none"
            else {"ok": signal_name == "none", "signal": signal_name}
        ),
    }
    if dispatched:
        receipt["attempted-operation"] = "newkey"
    if backend_receipt is not None:
        receipt["backendReceipt"] = _scrub(backend_receipt, secrets)
    return receipt


def _validate_service(service: object) -> None:
    if not isinstance(service, str) or not service or len(service) > _MAX_SERVICE_NAME:
        raise RequestError("keyman-newkey-service-invalid")
    if not service.isascii() or not all(
        "A" <= char <= "Z"
        or "a" <= char <= "z"
        or "0" <= char <= "9"
        or char == "_"
        for char in service
    ) or service == "service_suite":
        raise RequestError("keyman-newkey-service-invalid")


def _field_bytes(value: object, signal_name: str) -> bytearray:
    if not isinstance(value, str) or not value or len(value) > _MAX_FIELD_VALUE:
        raise RequestError(signal_name)
    try:
        encoded = bytearray(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise RequestError(signal_name) from None
    if (
        not encoded
        or len(encoded) > _MAX_FIELD_VALUE
        or any(byte in encoded for byte in (0, 10, 13, 34))
    ):
        encoded[:] = b"\0" * len(encoded)
        raise RequestError(signal_name)
    return encoded


def _zero(buffer: bytearray | None) -> None:
    if buffer is not None:
        buffer[:] = b"\0" * len(buffer)


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        try:
            process.kill()
        except OSError:
            pass
    try:
        process.wait(timeout=1)
    except (OSError, subprocess.SubprocessError):
        try:
            process.kill()
        except OSError:
            pass


def _drain_stream(stream, buffer: bytearray, state: dict[str, bool]) -> None:
    try:
        while True:
            chunk = stream.read(8192)
            if not chunk:
                return
            remaining = MAX_OUTPUT - len(buffer)
            if remaining > 0:
                buffer.extend(chunk[:remaining])
            if len(chunk) > remaining:
                state["overflow"] = True
    except (OSError, ValueError):
        state["read_failed"] = True


def _write_stdin(stream, body: bytearray, state: dict[str, bool]) -> None:
    try:
        stream.write(body)
        stream.flush()
    except (BrokenPipeError, OSError, ValueError):
        state["write_failed"] = True
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _relay_input(source, target, state: dict[str, bool]) -> None:
    reusable = bytearray(_READ_CHUNK)
    try:
        reader = getattr(source, "readinto", None)
        if callable(reader):
            while True:
                try:
                    count = reader(reusable)
                except (OSError, UnicodeError, ValueError):
                    state["read_failed"] = True
                    break
                if not isinstance(count, int):
                    state["read_failed"] = True
                    break
                if count <= 0:
                    break
                try:
                    view = memoryview(reusable)[:count]
                    offset = 0
                    while offset < count:
                        written = target.write(view[offset:])
                        if written is None or written <= 0:
                            state["write_failed"] = True
                            return
                        offset += written
                    target.flush()
                except (BrokenPipeError, OSError, ValueError):
                    state["write_failed"] = True
                    break
                finally:
                    reusable[:count] = b"\0" * count
            return

        while True:
            try:
                chunk = source.read(_READ_CHUNK)
            except (OSError, UnicodeError, ValueError):
                state["read_failed"] = True
                break
            if not chunk:
                break
            try:
                if isinstance(chunk, str):
                    relay = bytearray(chunk.encode("utf-8", "surrogateescape"))
                elif isinstance(chunk, (bytes, bytearray)):
                    relay = bytearray(chunk)
                else:
                    state["read_failed"] = True
                    break
            except UnicodeEncodeError:
                state["read_failed"] = True
                break
            finally:
                chunk = None
            try:
                view = memoryview(relay)
                offset = 0
                while offset < len(relay):
                    written = target.write(view[offset:])
                    if written is None or written <= 0:
                        state["write_failed"] = True
                        break
                    offset += written
                target.flush()
            except (BrokenPipeError, OSError, ValueError):
                state["write_failed"] = True
                break
            finally:
                _zero(relay)
    finally:
        _zero(reusable)
        try:
            target.close()
        except (OSError, ValueError):
            pass


_MISSING_RECEIPT_SIGNAL = object()


def _receipt_output(output: bytearray) -> bool:
    try:
        value = json.loads(output)
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError):
        return False
    if not isinstance(value, dict):
        return False
    stop = value.get("stop")
    signal = receipt_member(value, "first_missing_signal", _MISSING_RECEIPT_SIGNAL)
    if not (isinstance(stop, dict) and stop.get("noun") == "keyman"
            and stop.get("verb") == "newkey"
            and isinstance(value.get("ok"), bool)
            and (isinstance(signal, str) or signal is None)):
        return False

    from agathodaimon._envelope import SCHEMA
    from agathodaimon._nidus.path import appliance_runtime_path
    from agathodaimon._seat import read_seats

    try:
        seats = read_seats(appliance_runtime_path("seats"))
    except ValueError:
        return False
    # Find the staff receipt in the shared catalog, not by the child's claim.
    receipt_family = SCHEMA.rsplit(".", 1)[0] + ".receipt"
    receipt_ids = [seat_id for seat_id in seats if seat_id.rsplit(".", 1)[0] == receipt_family]
    if len(receipt_ids) != 1:
        return False
    receipt_id = receipt_ids[0]
    entry = seats[receipt_id]
    if entry["state"] == "absent":
        return True
    if entry["state"] != "loaded" or value.get("schema") != receipt_id:
        return False
    # The shared stop receipt declares stop; the arpeggio aggregate does not.
    fields = entry["seat"].get("fields")
    return isinstance(fields, dict) and "stop" in fields


def _root_reexec(args: list[str], source, *, interactive=False) -> tuple[bytearray, int] | None:
    argv = [
        "/usr/bin/sudo",
        "-n",
        "/usr/local/sbin/agathodaimon/cli.py",
        "keyman",
        "newkey",
        *args,
    ]
    try:
        process = nidus_popen(
            argv,
            stdin=None if interactive else subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    output = bytearray()
    output_state = {"overflow": False, "read_failed": False}
    input_state = {"read_failed": False, "write_failed": False}
    if process.stdout is None or (not interactive and process.stdin is None):
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait()
        except (OSError, subprocess.SubprocessError):
            pass
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
        return None

    output_thread = threading.Thread(
        target=_drain_stream, args=(process.stdout, output, output_state), daemon=True
    )
    input_thread = None
    if not interactive:
        if isinstance(source, bytearray):
            writer, writer_args = _write_stdin, (process.stdin, source, input_state)
        else:
            writer, writer_args = _relay_input, (source, process.stdin, input_state)
        input_thread = threading.Thread(target=writer, args=writer_args, daemon=True)
    started = []
    try:
        output_thread.start()
        started.append(output_thread)
        if input_thread is not None:
            input_thread.start()
            started.append(input_thread)
    except RuntimeError:
        try:
            process.kill()
        except OSError:
            pass

    returncode = None
    try:
        returncode = process.wait()
    except (OSError, subprocess.SubprocessError):
        try:
            process.kill()
        except OSError:
            pass
        try:
            returncode = process.wait()
        except (OSError, subprocess.SubprocessError):
            pass
    for thread in started:
        thread.join()
    for stream in (process.stdin, process.stdout):
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    retained = False
    try:
        if (
            returncode is None
            or output_state["overflow"]
            or output_state["read_failed"]
            or (input_thread is not None and (input_state["read_failed"] or input_state["write_failed"]))
            or not _receipt_output(output)
        ):
            return None
        retained = True
        return output, returncode
    finally:
        if not retained:
            _zero(output)


def _run_child(argv: list[str], body: bytearray) -> dict[str, Any] | None:
    try:
        process = nidus_popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            start_new_session=True,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    stdout = bytearray()
    stderr = bytearray()
    stdout_state = {"overflow": False, "read_failed": False}
    stderr_state = {"overflow": False, "read_failed": False}
    stdin_state = {"write_failed": False}
    stdin_stream = process.stdin
    stdout_stream = process.stdout
    stderr_stream = process.stderr
    streams = (stdin_stream, stdout_stream, stderr_stream)
    if stdin_stream is None or stdout_stream is None or stderr_stream is None:
        _kill_process_group(process)
        for stream in streams:
            if stream is not None:
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
        return {
            "returncode": None,
            "stdout": stdout,
            "stderr": stderr,
            "timed_out": False,
            "thread_failed": True,
            "stdout_state": stdout_state,
            "stderr_state": stderr_state,
            "stdin_state": stdin_state,
        }

    threads = [
        threading.Thread(target=_write_stdin, args=(stdin_stream, body, stdin_state), daemon=True),
        threading.Thread(target=_drain_stream, args=(stdout_stream, stdout, stdout_state), daemon=True),
        threading.Thread(target=_drain_stream, args=(stderr_stream, stderr, stderr_state), daemon=True),
    ]
    started_threads = []
    thread_failed = False
    try:
        for thread in threads:
            thread.start()
            started_threads.append(thread)
    except RuntimeError:
        thread_failed = True
        _kill_process_group(process)
        for stream in (stdin_stream, stdout_stream, stderr_stream):
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    timed_out = False
    returncode: int | None = None
    try:
        returncode = process.wait(timeout=_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_group(process)
    except (OSError, subprocess.SubprocessError):
        thread_failed = True
        _kill_process_group(process)

    for thread in started_threads:
        thread.join(timeout=1)
    if any(thread.is_alive() for thread in started_threads):
        _kill_process_group(process)
        for stream in (stdin_stream, stdout_stream, stderr_stream):
            try:
                stream.close()
            except (OSError, ValueError):
                pass
        for thread in started_threads:
            thread.join(timeout=1)
        if any(thread.is_alive() for thread in started_threads):
            thread_failed = True

    for stream in streams:
        if stream is not None:
            try:
                stream.close()
            except (OSError, ValueError):
                pass

    return {
        "returncode": returncode,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "thread_failed": thread_failed,
        "stdout_state": stdout_state,
        "stderr_state": stderr_state,
        "stdin_state": stdin_state,
    }


def _backend_outcome(
    result: dict[str, Any] | None,
    *,
    dispatched: bool,
    service: str,
    username: str,
    replace: bool,
    secrets: set[str],
) -> dict[str, Any]:
    if result is None:
        return _receipt(
            "keyman-newkey-backend-unavailable",
            mutation=False,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )

    stdout: bytearray = result["stdout"]
    stderr: bytearray = result["stderr"]
    if result["timed_out"]:
        return _receipt(
            "keyman-newkey-backend-timeout",
            mutation=None,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )
    if (
        result["thread_failed"]
        or result["stdin_state"]["write_failed"]
        or result["stdout_state"]["read_failed"]
        or result["stderr_state"]["read_failed"]
    ):
        return _receipt(
            "keyman-newkey-backend-failed",
            mutation=None,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )
    if result["stdout_state"]["overflow"] or result["stderr_state"]["overflow"]:
        return _receipt(
            "keyman-newkey-backend-output-too-large",
            mutation=None,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )

    returncode = result["returncode"]
    if (
        returncode == 2
        and not stdout
        and bytes(stderr).rstrip(b"\n") == b"ERROR: key file already exists"
    ):
        return _receipt(
            "keyman-newkey-key-already-exists",
            mutation=False,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )
    if returncode != 0:
        return _receipt(
            "keyman-newkey-backend-failed",
            mutation=None,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )

    try:
        backend = json.loads(stdout)
    except (UnicodeError, json.JSONDecodeError, RecursionError, TypeError):
        backend = None
    if isinstance(backend, dict):
        _collect_secret_values(backend, secrets)
    payload = backend.get("payload") if isinstance(backend, dict) else None
    if (
        not isinstance(backend, dict)
        or backend.get("schema") != "keyman.receipt.v1"
        or backend.get("ok") is not True
        or backend.get("command") != "newkey"
        or backend.get("secret_free") is not True
        or not isinstance(payload, dict)
        or payload.get("service") != service
    ):
        backend = None
        return _receipt(
            "keyman-newkey-backend-receipt-invalid",
            mutation=None,
            secrets=secrets,
            dispatched=dispatched,
            service=service,
            username=username,
            replace=replace,
        )

    receipt = _receipt(
        "none",
        mutation=True,
        secrets=secrets,
        dispatched=dispatched,
        service=service,
        username=username,
        replace=replace,
        backend_receipt=backend,
    )
    backend = None
    return receipt


def _store_validated(service, username, replace, username_bytes, password_bytes, secrets):
    body = bytearray(b'username="')
    child_result = None
    try:
        body.extend(username_bytes)
        body.extend(b'"\npassword="')
        body.extend(password_bytes)
        body.extend(b'"\n')
        argv = [PREFIX[-1], "newkey", "--stdin", service]
        if replace:
            argv.append("--replace")
        # The deed is metadata-only, including for a value repeated in a label.
        target = "" if any(secret in service for secret in secrets) else service
        child_result = call("newkey", _run_child, argv, body, deed_target=target)
        return _backend_outcome(child_result, dispatched=child_result is not None, service=service,
                                username=username, replace=replace, secrets=secrets)
    finally:
        _zero(body)
        if child_result is not None:
            _zero(child_result.get("stdout"))
            _zero(child_result.get("stderr"))


class KeyWrite(NamedTuple):
    ok: bool
    signal: str
    mutation: bool | None


_NEWKEY_SIGNALS = frozenset({
    "keyman-newkey-backend-unavailable", "keyman-newkey-backend-timeout",
    "keyman-newkey-backend-failed", "keyman-newkey-backend-output-too-large",
    "keyman-newkey-key-already-exists", "keyman-newkey-backend-receipt-invalid",
    "keyman-newkey-root-required", "keyman-newkey-staff-failed",
    "keyman-newkey-service-invalid", "keyman-newkey-username-invalid",
    "keyman-newkey-password-invalid", "keyman-newkey-password-source-unreadable",
})


def _write_outcome(receipt, returncode=None):
    mutation = receipt_member(receipt, "mutation_performed")
    ok = receipt.get("ok") is True and mutation is True and returncode in (None, 0)
    if ok:
        return KeyWrite(True, "none", True)
    signal_name = receipt_signal(receipt)
    if not isinstance(signal_name, str) or signal_name not in _NEWKEY_SIGNALS:
        signal_name = "keyman-newkey-staff-failed"
    return KeyWrite(False, signal_name, mutation if isinstance(mutation, bool) else None)


def _refusal_deed(started):
    send("keyman", "newkey", False, duration_ms=int((time.monotonic() - started) * 1000))


def store_key(service: str, password: bytes | bytearray, *, username: str, replace: bool = False) -> KeyWrite:
    """Write one credential via Keyman, consuming any supplied bytearray.

    Input bytes are exact UTF-8, not a line from stdin. Transient copies and
    the caller's mutable buffer are wiped; immutable input remains caller-owned.
    Only a fixed verdict, refusal code, and mutation fact leave custody.
    """
    started = time.monotonic()
    secret = password if isinstance(password, bytearray) else None
    username_bytes = output = None
    dispatch_begun = False
    try:
        _validate_service(service)
        username_bytes = _field_bytes(username, "keyman-newkey-username-invalid")
        if isinstance(password, bytes):
            secret = bytearray(password)
        if (not secret or len(secret) > _MAX_FIELD_VALUE
                or any(byte in secret for byte in (0, 10, 13, 34))):
            raise RequestError("keyman-newkey-password-invalid")
        try:
            secrets = {secret.decode("utf-8")}
        except UnicodeError:
            raise RequestError("keyman-newkey-password-invalid") from None
        if os.geteuid() == 0:
            dispatch_begun = True
            return _write_outcome(_store_validated(service, username, replace, username_bytes, secret, secrets))
        args = [service, "--username", username, "--pword", "-"]
        if replace:
            args.append("--replace")
        delegated = _root_reexec(args, secret)
        if delegated is None:
            return KeyWrite(False, "keyman-newkey-root-required", False)
        dispatch_begun = True  # The root stop owns the native custody deed.
        output, returncode = delegated
        return _write_outcome(json.loads(output), returncode)
    except RequestError as error:
        return KeyWrite(False, error.signal, False)
    except Exception:
        return KeyWrite(False, "keyman-newkey-staff-failed", None if dispatch_begun else False)
    finally:
        _zero(secret)
        _zero(username_bytes)
        _zero(output)
        if not dispatch_begun:
            _refusal_deed(started)
