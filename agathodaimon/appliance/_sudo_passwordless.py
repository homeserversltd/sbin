"""Shared sudoers-fragment actions and envelope adapters."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from typing import Sequence

from agathodaimon._envelope import SCHEMA, EnvelopeError, attach, invalid_kernel_fields, read
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon._nidus.receipt_fields import nullable_signal

_DIRECTORY = "/etc/sudoers.d"
_TARGET = "owner-nopasswd"
_PATH = f"{_DIRECTORY}/{_TARGET}"
_FRAGMENT = b"owner ALL=(ALL:ALL) NOPASSWD: ALL\n"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW | _CLOEXEC
_FILE_FLAGS = os.O_RDONLY | _NOFOLLOW | _CLOEXEC
_READ_WORDS = ("read", "status", "get")
_REQUEST_FIELDS = ("passwordless", "op")


def effective_operation(payload: dict, remainder: Sequence[str] = ()) -> str | None:
    if len(remainder) > 1 or (remainder and remainder[0] not in _READ_WORDS):
        return None
    if "passwordless" in payload:
        if not remainder and "op" not in payload and type(payload["passwordless"]) is bool:
            return "set"
        return None
    op = payload.get("op", remainder[0] if remainder else None)
    return op if op in _READ_WORDS else None


def requires_exousia(envelope: dict | None, remainder: list[str]) -> bool:
    if envelope is None:
        return effective_operation({}, remainder) not in _READ_WORDS
    if not isinstance(envelope, dict):
        return True
    payload = envelope
    if "schema" in envelope:
        if envelope["schema"] != SCHEMA or invalid_kernel_fields(envelope):
            return True
        payload = envelope.get("payload")
    elif "payload" in envelope:
        return True
    if not isinstance(payload, dict) or effective_operation(payload, remainder) not in _READ_WORDS:
        return True

    # Hints cannot establish a read. They can only invalidate the exemption
    # when they disagree with the operation the stop actually understands.
    containers = (payload,) if envelope is payload else (payload, envelope)
    for container in containers:
        for hint in (container, container.get("metadata", {})):
            if not isinstance(hint, dict) or "passwordless" in hint or "args" in hint:
                return True
            if any(hint[key] not in _READ_WORDS
                   for key in ("op", "action", "operation", "verb") if key in hint):
                return True
    if "transition" in envelope:
        transition = envelope["transition"]
        if not isinstance(transition, str):
            return True
        parts = [part for part in re.split(r"[./:]", transition) if part]
        if not parts or parts[-1] not in (*_READ_WORDS, "sudo-passwordless", "appliance-sudo-passwordless"):
            return True
    return False


class _VisudoRefused(Exception):
    """The candidate sudoers fragment did not pass visudo."""


def _open_sudoers_directory() -> int:
    """Open the fixed parent through no-follow directory descriptors."""
    descriptor = os.open("/", _DIRECTORY_FLAGS)
    try:
        for component in ("etc", "sudoers.d"):
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != 0
                or stat.S_IMODE(metadata.st_mode) & 0o022
            ):
                raise OSError("unsafe sudoers directory")
            following = os.open(component, _DIRECTORY_FLAGS, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = following
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or stat.S_IMODE(metadata.st_mode) & 0o022
        ):
            raise OSError("unsafe sudoers directory")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _lstat_present(directory_fd: int) -> bool:
    try:
        os.stat(_TARGET, dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _metadata_is_exact(metadata: os.stat_result) -> bool:
    return (
        stat.S_ISREG(metadata.st_mode)
        and metadata.st_uid == 0
        and metadata.st_gid == 0
        and stat.S_IMODE(metadata.st_mode) == 0o440
    )


def _fragment_is_exact(directory_fd: int) -> bool:
    """Read only the named leaf, refusing symlinks and inode races."""
    try:
        before = os.stat(_TARGET, dir_fd=directory_fd, follow_symlinks=False)
        if not _metadata_is_exact(before):
            return False
        descriptor = os.open(_TARGET, _FILE_FLAGS, dir_fd=directory_fd)
    except OSError:
        return False
    try:
        after = os.fstat(descriptor)
        if (
            (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
            or not _metadata_is_exact(after)
        ):
            return False
        content = bytearray()
        while len(content) <= len(_FRAGMENT):
            block = os.read(descriptor, len(_FRAGMENT) + 1 - len(content))
            if not block:
                break
            content.extend(block)
        return bytes(content) == _FRAGMENT
    except OSError:
        return False
    finally:
        os.close(descriptor)


def _readback(directory_fd: int | None, *, inspect_fragment: bool) -> tuple[bool | None, bool | None]:
    if directory_fd is None:
        return None, None
    try:
        present = _lstat_present(directory_fd)
    except OSError:
        return None, None
    if not present:
        return False, False
    if inspect_fragment:
        return (True if _fragment_is_exact(directory_fd) else None), True
    return True, True


def _emit(
    *,
    ok: bool,
    passwordless: bool | None,
    fragment_present: bool | None,
    changed: bool,
    signal: str,
    request,
) -> int:
    receipt = {
        "ok": ok,
        "passwordless": passwordless,
        "fragment_present": fragment_present,
        "changed": changed,
        "path": _PATH,
        "first_missing_signal": nullable_signal(signal),
    }
    if request is not None:
        receipt = attach(receipt, request)
    print(json.dumps(receipt, separators=(",", ":")))
    return 0 if ok else 1


def _failure(signal: str, request, directory_fd: int | None, changed: bool) -> int:
    passwordless, present = _readback(directory_fd, inspect_fragment=True)
    return _emit(
        ok=False,
        passwordless=passwordless,
        fragment_present=present,
        changed=changed,
        signal=f"agathodaimon-sudo-passwordless-{signal}",
        request=request,
    )


def _install_fragment(directory_fd: int) -> None:
    # Validate the exact bytes before even staging a file in sudoers.d.
    fragment = _FRAGMENT
    try:
        result = nidus_run(
            ["/usr/sbin/visudo", "-cf", "-"],
            input=fragment,
            text=False,
            discard_stdout=True,
            discard_stderr=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise _VisudoRefused from exc
    if result.returncode != 0:
        raise _VisudoRefused
    atomic_replace_at(directory_fd, _TARGET, fragment, 0o440, owner=(0, 0))


def read_only(request) -> int:
    try:
        directory_fd = _open_sudoers_directory()
    except OSError:
        return _failure("write-failed", request, None, False)
    try:
        try:
            present = _lstat_present(directory_fd)
        except OSError:
            return _failure("write-failed", request, directory_fd, False)
        return _emit(
            ok=True,
            passwordless=present,
            fragment_present=present,
            changed=False,
            signal="none",
            request=request,
        )
    finally:
        os.close(directory_fd)


def converge(passwordless: bool, request) -> int:
    try:
        directory_fd = _open_sudoers_directory()
    except OSError:
        return _failure("write-failed", request, None, False)

    changed = False
    try:
        if passwordless:
            if not _fragment_is_exact(directory_fd):
                try:
                    _install_fragment(directory_fd)
                except _VisudoRefused:
                    return _failure("visudo-refused", request, directory_fd, changed)
                changed = True
                os.fsync(directory_fd)
            try:
                present = _lstat_present(directory_fd)
            except OSError:
                return _failure("write-failed", request, directory_fd, changed)
            if not present or not _fragment_is_exact(directory_fd):
                return _failure("write-failed", request, directory_fd, changed)
            return _emit(
                ok=True,
                passwordless=True,
                fragment_present=True,
                changed=changed,
                signal="none",
                request=request,
            )

        try:
            present = _lstat_present(directory_fd)
        except OSError:
            return _failure("write-failed", request, directory_fd, changed)
        if present:
            try:
                os.unlink(_TARGET, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            else:
                changed = True
                os.fsync(directory_fd)
        try:
            present = _lstat_present(directory_fd)
        except OSError:
            return _failure("write-failed", request, directory_fd, changed)
        if present:
            return _failure("write-failed", request, directory_fd, changed)
        return _emit(
            ok=True,
            passwordless=False,
            fragment_present=False,
            changed=changed,
            signal="none",
            request=request,
        )
    except OSError:
        return _failure("write-failed", request, directory_fd, changed)
    finally:
        os.close(directory_fd)


def _read_request(*, known_fields: Sequence[str]) -> tuple[object | None, bool]:
    request = None
    try:
        request = read(known_fields=known_fields)
        return request, True
    except (EnvelopeError, OSError, UnicodeError, ValueError):
        return None, False


def legacy_main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    request, request_valid = _read_request(known_fields=_REQUEST_FIELDS)

    if os.geteuid() != 0:
        return _emit(
            ok=False,
            passwordless=None,
            fragment_present=None,
            changed=False,
            signal="agathodaimon-sudo-passwordless-root-required",
            request=request,
        )
    if not request_valid or args or request is None:
        return _emit(
            ok=False,
            passwordless=None,
            fragment_present=None,
            changed=False,
            signal="agathodaimon-sudo-passwordless-payload-invalid",
            request=request,
        )

    payload = request.payload
    operation = effective_operation(payload)
    if operation == "read":
        return read_only(request)
    if operation == "set":
        return converge(payload["passwordless"], request)
    return _failure("payload-invalid", request, None, False)


def read_main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    request, request_valid = _read_request(known_fields=())
    if os.geteuid() != 0:
        return _emit(
            ok=False,
            passwordless=None,
            fragment_present=None,
            changed=False,
            signal="agathodaimon-sudo-passwordless-root-required",
            request=request,
        )
    if not request_valid or args or request is None:
        return _emit(
            ok=False,
            passwordless=None,
            fragment_present=None,
            changed=False,
            signal="agathodaimon-sudo-passwordless-payload-invalid",
            request=request,
        )
    return read_only(request)


def set_main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    request, request_valid = _read_request(known_fields=("passwordless",))
    if os.geteuid() != 0:
        return _emit(
            ok=False,
            passwordless=None,
            fragment_present=None,
            changed=False,
            signal="agathodaimon-sudo-passwordless-root-required",
            request=request,
        )
    if not request_valid or args or request is None or type(request.payload.get("passwordless")) is not bool:
        return _failure("payload-invalid", request, None, False)
    return converge(request.payload["passwordless"], request)
