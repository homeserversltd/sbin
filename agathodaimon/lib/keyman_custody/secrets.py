"""Keyman owner secret registration and custody policy."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import time
import unicodedata

from agathodaimon._envelope import wipe_bytes
from agathodaimon._nidus.json_splice import load, object_members
from agathodaimon._nidus.lock import held, household_config_held
from agathodaimon._nidus.path import appliance_runtime_path, rooted_path, runtime_root
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon.lib.identity_lock import identity_lock_path
from .common import _scrub
from .newkey import store_key
from agathodaimon._nidus.receipt_fields import nullable_signal

_PREFIX = "keyman-secret-"
SECRET_NAME = re.compile(r"[A-Za-z0-9_]{1,64}")
_NEWKEY_SIGNAL = re.compile(r"keyman-newkey-([a-z0-9-]{1,80})")


class Refusal(Exception):
    """Only fixed signals or a validated, secret-free newkey signal tail."""


def _valid_about(about):
    return about is None or (isinstance(about, str) and len(about) <= 200 and
                            all(unicodedata.category(c) not in {"Cc", "Cs"} for c in about))


def _valid_value(value):
    return (isinstance(value, bytearray) and 1 <= len(value) <= 511 and
            not any(c in value for c in b'\0\r\n"'))


def _public_fields(name, about, value):
    # Neither the service label (which newkey takes on argv) nor the public
    # description may carry a copy of the submitted value.
    if value in name.encode("utf-8"):
        raise Refusal("name-invalid")
    if about is not None and value in about.encode("utf-8"):
        raise Refusal("about-invalid")


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def config_snapshot(directory, filename):
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode):
            raise Refusal("config-invalid")
        raw = stream.read().decode("utf-8")
        if _identity(os.fstat(stream.fileno())) != _identity(meta):
            raise Refusal("config-changed")
    return raw, meta


def replace_config(directory, filename, raw, meta, updated):
    def _verify_unchanged(_dir_fd, _tmp_name):
        try:
            current, current_meta = config_snapshot(_dir_fd, filename)
        except FileNotFoundError:
            raise Refusal("config-changed") from None
        if current != raw or _identity(meta) != _identity(current_meta):
            raise Refusal("config-changed")

    atomic_replace_at(directory, filename, updated, stat.S_IMODE(meta.st_mode),
                      (meta.st_uid, meta.st_gid), prefix=".config.", fsync_dir=True,
                      before_replace=_verify_unchanged)


def register_entries(raw, name):
    document = load(raw)
    section = document.get("secrets")
    if section is not None and not isinstance(section, dict):
        raise Refusal("register-invalid")
    entries = None if section is None else section.get("entries")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        raise Refusal("register-invalid")
    matched = None
    matches = 0
    for index, entry in enumerate(entries):
        listed = entry.get("name") if isinstance(entry, dict) else None
        if not isinstance(listed, str) or listed.lower() != name.lower():
            continue
        if entry.get("builtin") is True:
            raise Refusal("name-builtin")
        matches += 1
        matched = index
    if matches > 1:
        raise Refusal("register-invalid")
    return section, entries, matched


def edit_register(raw, section, entries):
    start, end, members = object_members(raw)
    rendered = json.dumps(entries, ensure_ascii=True)
    if section is None:
        key = "secrets"
        rendered = '{"entries": ' + rendered + "}"
    else:
        key = "entries"
        start, end, members = object_members(raw, members["secrets"][0])
    if key in members:
        first, last = members[key]
        return raw[:first] + rendered + raw[last:]

    # Insert before the closing trivia, leaving even CRLF and outer whitespace
    # byte-for-byte as they were. Keep the local member spacing when multiline.
    insertion_at = max((span[1] for span in members.values()), default=start + 1)
    spacer = " " if members else ""
    if "\n" in raw[start:end]:
        lead = raw[start + 1:insertion_at]
        newline = "\r\n" if "\r\n" in raw[start:end] else "\n"
        spacer = lead[:len(lead) - len(lead.lstrip(" \t\r\n"))] if members else newline + "  "
    insertion = ("," if members else "") + spacer + json.dumps(key) + ": " + rendered
    return raw[:insertion_at] + insertion + raw[insertion_at:]


def _vault_dir():
    try:
        scratch = os.environ.get("CADUCEUS_ROOT") if runtime_root() != Path("/") else None
        if scratch != os.environ.get("KEYMAN_ROOT"):
            raise ValueError("mismatched roots")
        return rooted_path("/vault/.keys")
    except (ValueError, OSError, RuntimeError):
        raise Refusal("vault-scratch-context-invalid") from None


def existing_key(name, owner):
    filename = name + ".key"
    try:
        directory = os.open(_vault_dir(), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            matches = {item for item in os.listdir(directory) if item.lower() == filename.lower()}
            if not matches:
                return False
            if (not owner or matches != {filename} or
                    not stat.S_ISREG(os.stat(filename, dir_fd=directory, follow_symlinks=False).st_mode)):
                raise Refusal("name-held")
            return True
        finally:
            os.close(directory)
    except OSError:
        # No vault directory (or no permission to enumerate it) is not proof
        # that the name is free. Never fall back to a different root.
        raise Refusal("vault-unobservable") from None


def _put(name, about, value, secrets, receipt):
    with held("keyman-secret-put", path=identity_lock_path().parent / "keyman-secret-put.lock"):
        return _put_locked(name, about, value, secrets, receipt)


def _put_locked(name, about, value, secrets, receipt):
    path = appliance_runtime_path("config")
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        raw, _ = config_snapshot(directory, path.name)
        section, entries, matched = register_entries(raw, name)
        owner = matched is not None and entries[matched].get("builtin") is False
        if matched is not None:
            name = entries[matched]["name"]  # Keyman's filename is case-sensitive.
            if not SECRET_NAME.fullmatch(name):
                raise Refusal("register-invalid")
        receipt["name"] = name
        existing = existing_key(name, owner)
        receipt["replaced"] = matched is not None or existing
        _public_fields(name, about, value)
        if os.geteuid() != 0:
            raise Refusal("vault-root-required")
    finally:
        os.close(directory)
    # Custody may launch a child; it must finish before taking the house lock.
    outcome = store_key(name, value, username="secret", replace=True)
    receipt["mutation_performed"] = outcome.mutation
    if not outcome.ok:
        match = _NEWKEY_SIGNAL.fullmatch(outcome.signal)
        tail = match[1] if match and all(secret not in match[1] for secret in secrets) else "refused"
        raise Refusal("vault-" + tail)
    with household_config_held():
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            raw, meta = config_snapshot(directory, path.name)
            section, entries, current = register_entries(raw, name)
            if (current is None) != (matched is None):
                raise Refusal("config-changed")
            if current is not None and (entries[current].get("name") != name or
                                        (entries[current].get("builtin") is False) != owner):
                raise Refusal("config-changed")
            entry = {"name": name, "about": about, "builtin": False}
            if current is None:
                entries.append(entry)
            else:
                entries[current] = entry
            updated = edit_register(raw, section, entries).encode("utf-8")
            replace_config(directory, path.name, raw, meta, updated)
        finally:
            os.close(directory)


def _safe_refusal_signal(signal, secrets, *, deed=False):
    # A submitted value can itself be a diagnostic. Keep the required namespace
    # and use a fixed fallback rather than replaying such a value in the tail.
    for candidate in (signal, _PREFIX + "refused", _PREFIX + "error"):
        if deed and len(candidate) > 40:  # The hyalos sender's signal limit.
            continue
        if all(secret in _PREFIX or secret not in candidate for secret in secrets):
            return candidate
    return _PREFIX + "error"


def _put_receipt():
    return {"ok": False, "first_missing_signal": None, "mutation_performed": False,
            "name": None, "about": None, "replaced": False}


def put_request_refusal(*, value_invalid: bool, started: float):
    """Record a refusal at the request boundary, before entering custody."""
    receipt = _put_receipt()
    receipt["first_missing_signal"] = nullable_signal(_PREFIX + ("value-invalid" if value_invalid else "request-invalid"))
    return _finish_put(receipt, set(), started)


def put_secret(name: str, about: str | None, value: bytes | bytearray | None, *, started: float | None = None):
    """Store and register an owner-managed value, consuming any bytearray.

    Preserve the lock, root and built-in protections of the Keyman put stop.
    Only redacted public facts are returned; immutable input stays caller-owned.
    """
    if started is None:
        started = time.monotonic()
    receipt = _put_receipt()
    secrets: set[str] = set()
    buffer = value if isinstance(value, bytearray) else None
    try:
        if isinstance(value, bytes):
            buffer = bytearray(value)
        if buffer:
            try:
                secrets.add(buffer.decode("utf-8"))
            except UnicodeError:
                raise Refusal("value-invalid") from None
        if not isinstance(name, str) or not SECRET_NAME.fullmatch(name):
            raise Refusal("name-invalid")
        receipt["name"] = name
        if not _valid_about(about):
            raise Refusal("about-invalid")
        receipt["about"] = about
        if not _valid_value(buffer):
            raise Refusal("value-invalid")
        _put(name, about, buffer, secrets, receipt)
        receipt["ok"] = True
    except Refusal as error:
        receipt["first_missing_signal"] = nullable_signal(_PREFIX + str(error))
    except (OSError, ValueError, RecursionError):
        receipt["first_missing_signal"] = nullable_signal(_PREFIX + "config-unavailable")
    finally:
        if buffer is not None:
            wipe_bytes(buffer)
    return _finish_put(receipt, secrets, started)


def _finish_put(receipt, secrets, started):
    # Scrub caller-derived metadata without changing the wire field names.
    for key in ("name", "about"):
        safe = _scrub(receipt[key], secrets)
        receipt[key] = None if isinstance(safe, str) and any(secret in safe for secret in secrets) else safe
    signal = receipt["first_missing_signal"]
    if not receipt["ok"]:
        receipt["first_missing_signal"] = nullable_signal(_safe_refusal_signal(signal, secrets))
        signal = _safe_refusal_signal(receipt["first_missing_signal"], secrets, deed=True)
    from agathodaimon._deed import send
    send("keyman", "secret-put", receipt["ok"], signal=signal,
         duration_ms=int((time.monotonic() - started) * 1000))
    return receipt
