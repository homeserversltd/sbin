"""Shared bounded, root-only Harmonia invocation machinery."""
from __future__ import annotations

import json
import os
import re
from typing import Any, Callable

from agathodaimon import _envelope
from agathodaimon._nidus.refusal import Refusal

_MAX_INPUT_BYTES = 64 * 1024
_HARMONIA = "/usr/local/bin/harmonia"
_SYSTEMD_RUN = "/usr/bin/systemd-run"
_IDENTIFIER = re.compile(r"^[A-Za-z0-9._-]+$")
_INVOCATION_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_INTENT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PROFILE_INDEX = re.compile(r"^/etc/harmonia/profiles/[a-z0-9-]+/index\.json$")


def _refuse(signal: str) -> int:
    print(json.dumps({"ok": False, "firstMissingSignal": signal}, separators=(",", ":")))
    return 1


def _request_object() -> tuple[dict[str, Any], Any, Any]:
    try:
        value = _envelope.read(max_input_bytes=_MAX_INPUT_BYTES).value
    except (_envelope.EnvelopeError, UnicodeError, RecursionError) as error:
        if str(error) == "agathodaimon-envelope-input-too-large":
            raise Refusal("harmonia-press-request-too-large") from error
        raise Refusal("harmonia-press-request-invalid") from error
    # A payload wrapper also takes precedence on the legacy schema-less form.
    payload = value.get("payload", value)
    if not isinstance(payload, dict):
        raise Refusal("harmonia-press-request-invalid")
    payload_intent_id = payload.get("intent_id")
    outer_intent_id = value.get("intent_id")
    return payload, payload_intent_id, outer_intent_id


def _allowed_update_options(args: list[str]) -> bool:
    """Admit at most one of each optional flag after the fixed update argv."""
    seen: set[str] = set()
    index = 0
    while index < len(args):
        flag = args[index]
        if flag in seen:
            return False
        seen.add(flag)
        index += 1
        if flag == "--intent-id":
            if index == len(args) or _INTENT_ID.fullmatch(args[index]) is None:
                return False
            index += 1
        elif flag != "--json":
            return False
    return True


def _property(invocation_id: str) -> str:
    return (
        "ExecStopPost=/bin/sh -c 'printf \"\\n__CADUCEUS_HARMONIA_EXIT_V1_"
        + invocation_id
        + "__|%s|%s\\n\" \"$$EXIT_CODE\" \"$$EXIT_STATUS\" >&2'"
    )


def _null_stdin() -> None:
    descriptor = os.open(os.devnull, os.O_RDONLY)
    try:
        os.dup2(descriptor, 0)
    finally:
        if descriptor != 0:
            os.close(descriptor)


def main(allowed_argv: Callable[[list[str]], bool]) -> int:
    try:
        payload, payload_intent_id, outer_intent_id = _request_object()
        if "argv" not in payload or "invocation_id" not in payload:
            raise Refusal("harmonia-press-request-invalid")
        command = payload["argv"]
        invocation_id = payload["invocation_id"]
        if not isinstance(command, list) or any(not isinstance(item, str) for item in command):
            raise Refusal("harmonia-press-argv-invalid")
        if not allowed_argv(command):
            raise Refusal("harmonia-press-argv-invalid")
        if not isinstance(invocation_id, str) or _INVOCATION_ID.fullmatch(invocation_id) is None:
            raise Refusal("harmonia-press-invocation-id-invalid")
        # Interactables share this runner, but do not consume intent IDs.
        if len(command) >= 2 and command[1] in ("update", "update-module"):
            # Only an explicit payload ID must satisfy the Harmonia option grammar.
            intent_id = payload_intent_id
            if intent_id is not None:
                if not isinstance(intent_id, str) or _INTENT_ID.fullmatch(intent_id) is None:
                    raise Refusal("harmonia-press-intent-id-invalid")
            elif isinstance(outer_intent_id, str) and _INTENT_ID.fullmatch(outer_intent_id) is not None:
                intent_id = outer_intent_id
            if intent_id is not None and "--intent-id" not in command:
                command = [*command, "--intent-id", intent_id]
        if os.geteuid() != 0:
            raise Refusal("harmonia-press-root-required")

        child_argv = [
            _SYSTEMD_RUN,
            "--quiet",
            "--wait",
            "--pipe",
            "--collect",
            "--property",
            _property(invocation_id),
            "--",
            *(item.replace("$", "$$") for item in command),
        ]
        _null_stdin()
        os.execv(_SYSTEMD_RUN, child_argv)
    except Refusal as error:
        return _refuse(error.signal)
    except OSError:
        return _refuse("harmonia-press-exec-refused")
    return 127
