"""Create a Keyman service credential through the Rust crown."""
from __future__ import annotations

import getpass
import os
import sys
import time
import warnings
from typing import Any

from agathodaimon.lib.keyman_custody import _emit
from agathodaimon.lib.keyman_custody.newkey import (
    RequestError, _MAX_FIELD_VALUE, _READ_CHUNK, _field_bytes, _receipt, _refusal_deed,
    _root_reexec, _store_validated, _validate_service, _zero,
)


def _preflight_password_argv(args: list[str], secrets: set[str]) -> None:
    for index, argument in enumerate(args):
        if not isinstance(argument, str):
            continue
        if argument.startswith("--pword="):
            value = argument.partition("=")[2]
            if value:
                secrets.add(value)
            raise RequestError("keyman-newkey-password-on-argv-refused")
        if argument == "--pword" and index + 1 < len(args):
            value = args[index + 1]
            if value != "-":
                if isinstance(value, str) and value:
                    secrets.add(value)
                raise RequestError("keyman-newkey-password-on-argv-refused")


def _parse_args(args: list[str], secrets: set[str]) -> tuple[str, str, bool, bool]:
    if not args:
        raise RequestError("keyman-newkey-argv-required")
    _preflight_password_argv(args, secrets)
    if not all(isinstance(argument, str) for argument in args):
        raise RequestError("keyman-newkey-arguments-invalid")

    service = args[0]
    username: str | None = None
    password_stdin = False
    replace = False
    seen_username = False
    seen_password = False
    seen_replace = False
    index = 1
    while index < len(args):
        argument = args[index]
        if argument == "--username":
            if seen_username or index + 1 >= len(args):
                raise RequestError("keyman-newkey-arguments-invalid")
            username = args[index + 1]
            seen_username = True
            index += 2
            continue
        if argument == "--pword":
            if seen_password or index + 1 >= len(args) or args[index + 1] != "-":
                raise RequestError("keyman-newkey-arguments-invalid")
            password_stdin = True
            seen_password = True
            index += 2
            continue
        if argument == "--replace":
            if seen_replace:
                raise RequestError("keyman-newkey-arguments-invalid")
            replace = True
            seen_replace = True
            index += 1
            continue
        raise RequestError("keyman-newkey-arguments-invalid")

    if not seen_username or username is None:
        raise RequestError("keyman-newkey-arguments-invalid")
    return service, username, password_stdin, replace


def _read_piped_password(secrets: set[str]) -> str:
    raw = bytearray()
    overflow = False
    unreadable = False
    invalid_text = False
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    try:
        while True:
            try:
                chunk = stream.read(_READ_CHUNK)
            except (OSError, UnicodeError, ValueError):
                unreadable = True
                break
            if not chunk:
                break
            if isinstance(chunk, str):
                try:
                    chunk = chunk.encode("utf-8")
                except UnicodeEncodeError:
                    invalid_text = True
                    continue
            elif not isinstance(chunk, (bytes, bytearray)):
                invalid_text = True
                continue
            if not overflow:
                if len(raw) + len(chunk) <= _MAX_FIELD_VALUE + 1:
                    raw.extend(chunk)
                else:
                    overflow = True
        if unreadable:
            raise RequestError("keyman-newkey-password-source-unreadable")
        if overflow or invalid_text:
            raise RequestError("keyman-newkey-password-invalid")
        if raw.endswith(b"\n"):
            del raw[-1:]
        try:
            password = raw.decode("utf-8")
        except UnicodeDecodeError:
            candidate = raw.decode("utf-8", "replace")
            if candidate:
                secrets.add(candidate)
            raise RequestError("keyman-newkey-password-invalid") from None
        if password:
            secrets.add(password)
        return password
    finally:
        raw[:] = b"\0" * len(raw)


def _prompt_password(service: str, secrets: set[str]) -> str:
    try:
        if not sys.stdin.isatty():
            raise RequestError("keyman-newkey-password-source-missing")
    except (AttributeError, OSError, ValueError):
        raise RequestError("keyman-newkey-password-source-missing") from None

    first: str | None = None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            first = getpass.getpass(f"password for {service}:")
            if isinstance(first, str) and first:
                secrets.add(first)
            second = getpass.getpass(f"password for {service}:")
            if isinstance(second, str) and second:
                secrets.add(second)
    except (EOFError, OSError, getpass.GetPassWarning):
        raise RequestError("keyman-newkey-password-source-missing") from None

    if not isinstance(first, str) or not isinstance(second, str):
        raise RequestError("keyman-newkey-password-invalid")
    if first != second:
        raise RequestError("keyman-newkey-password-mismatch")
    return first


def _write_passthrough(output: bytearray) -> None:
    stream = getattr(sys.stdout, "buffer", None)
    if stream is not None:
        view = memoryview(output)
        offset = 0
        while offset < len(view):
            written = stream.write(view[offset:])
            if written is None or written <= 0:
                raise OSError("stdout-write-failed")
            offset += written
        stream.flush()
        return
    sys.stdout.write(output.decode("utf-8", "surrogateescape"))
    sys.stdout.flush()


def main(argv=None):
    started = time.monotonic()
    secrets: set[str] = set()
    service: str | None = None

    username: str | None = None
    replace: bool | None = None
    username_bytes: bytearray | None = None
    password_bytes: bytearray | None = None
    root_result: tuple[bytearray, int] | None = None
    dispatch_begun = False
    receipt: dict[str, Any] | None = None
    try:
        if argv is None:
            args: list[str] = []
        elif isinstance(argv, (list, tuple)):
            args = list(argv)
        else:
            raise RequestError("keyman-newkey-arguments-invalid")

        service, username, password_stdin, replace = _parse_args(args, secrets)
        _validate_service(service)

        username_bytes = _field_bytes(username, "keyman-newkey-username-invalid")

        if os.geteuid() != 0:
            try:
                interactive = bool(sys.stdin.isatty())
            except (AttributeError, OSError, ValueError):
                interactive = False
            try:
                source = None if interactive else getattr(sys.stdin, "buffer", sys.stdin)
            except (AttributeError, OSError, UnicodeError, ValueError):
                source = sys.stdin
            root_result = _root_reexec(args, source, interactive=interactive)
            if root_result is None:
                receipt = _receipt(
                    "keyman-newkey-root-required",
                    mutation=False,
                    secrets=secrets,
                    service=service,
                    username=username,
                    replace=replace,
                )
        else:
            password = (
                _read_piped_password(secrets)
                if password_stdin
                else _prompt_password(service, secrets)
            )
            if password:
                secrets.add(password)
            password_bytes = _field_bytes(password, "keyman-newkey-password-invalid")

            dispatch_begun = True
            receipt = _store_validated(service, username, replace, username_bytes, password_bytes, secrets)
    except RequestError as error:
        receipt = _receipt(
            error.signal,
            mutation=False,
            secrets=secrets,
            service=service,
            username=username,
            replace=replace,
        )
    except Exception:
        receipt = _receipt(
            "keyman-newkey-staff-failed",
            mutation=(None if dispatch_begun else False),
            secrets=secrets,
            dispatched=dispatch_begun,
            service=service,
            username=username,
            replace=replace,
        )
    finally:
        _zero(username_bytes)
        _zero(password_bytes)

    if root_result is not None:
        output, returncode = root_result
        try:
            _write_passthrough(output)
        except OSError:
            pass
        finally:
            _zero(output)
        return returncode
    assert receipt is not None
    if not dispatch_begun:
        # No backend invocation occurred to emit a deed for this refusal.
        _refusal_deed(started)
    return _emit(receipt, None, secrets)
