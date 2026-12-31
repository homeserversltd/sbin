"""Shared bounded, root-only Harmonia invocation machinery."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re
import subprocess
from typing import Any, Callable
from uuid import uuid4

from agathodaimon import _envelope
from agathodaimon._nidus.refusal import Refusal

from ._module_toggle import list_disabled, toggle
from agathodaimon._nidus.receipt_fields import nullable_signal

_MAX_INPUT_BYTES = 64 * 1024
_HARMONIA = "/usr/local/bin/harmonia"
_SYSTEMD_RUN = "/usr/bin/systemd-run"
_IDENTIFIER = re.compile(r"^[A-Za-z0-9._-]+$")
_INVOCATION_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_INTENT_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PROFILE_INDEX = re.compile(r"^/etc/harmonia/profiles/[a-z0-9-]+/index\.json$")


def _refuse(signal: str) -> int:
    print(json.dumps({"ok": False, "first_missing_signal": nullable_signal(signal)}, separators=(",", ":")))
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


def _envelope_command(envelope: Any, allowed_argv: Callable[[list[str]], bool]) -> list[str]:
    """Check the kernel and the stop's existing authority without rebuilding the envelope."""
    if not isinstance(envelope, dict):
        raise Refusal("harmonia-press-envelope-invalid")
    intent_id = envelope.get("intent_id")
    transition = envelope.get("transition")
    if (
        envelope.get("schema") != "harmonia.command.v1"
        or not isinstance(intent_id, str)
        or _INTENT_ID.fullmatch(intent_id) is None
        or not isinstance(transition, str)
        or not transition
        or "version" not in envelope
        or "timestamp" not in envelope
    ):
        raise Refusal("harmonia-press-envelope-kernel-invalid")

    flags = envelope.get("flags")
    flags = flags if isinstance(flags, dict) else {}
    target = envelope.get("target")
    target = target if isinstance(target, dict) else {}
    # Match Harmonia's plain-name-first, null-falls-back flag lookup.
    apply = flags.get("apply")
    if apply is None:
        apply = flags.get("--apply")
    applying = apply is True
    if transition == "update-check":
        if applying:
            raise Refusal("harmonia-press-envelope-transition-refused")
        authority_argv = [_HARMONIA, "update", "--check"]
    elif transition == "update":
        authority_argv = [_HARMONIA, "update"] + (["--apply"] if applying else [])
    elif transition == "update-module":
        module = flags.get("module")
        profile = target.get("profile_index_json")
        # Missing target is the primitive; this value is only for the
        # allowlist check, never substituted into the forwarded envelope.
        if profile is None:
            profile = "/etc/harmonia/profiles/local/index.json"
        if not isinstance(module, str) or not isinstance(profile, str):
            raise Refusal("harmonia-press-envelope-transition-refused")
        authority_argv = [_HARMONIA, "update-module", profile, "--module", module]
        if applying:
            authority_argv.append("--apply")
    elif transition == "interactable/list":
        if applying:
            raise Refusal("harmonia-press-envelope-transition-refused")
        authority_argv = [_HARMONIA, "interactable", "list", "--json"]
    elif transition in ("interactable/run", "interactable/silence", "interactable/unsilence"):
        identifier = target.get("id")
        if not isinstance(identifier, str):
            raise Refusal("harmonia-press-envelope-transition-refused")
        authority_argv = [_HARMONIA, "interactable", transition.split("/", 1)[1], identifier]
    else:
        raise Refusal("harmonia-press-envelope-transition-refused")
    if not allowed_argv(authority_argv):
        raise Refusal("harmonia-press-envelope-transition-refused")
    return [_HARMONIA, "--envelope", json.dumps(envelope, separators=(",", ":"))]


def main(allowed_argv: Callable[[list[str]], bool], *, detach: bool = False) -> int:
    try:
        payload, payload_intent_id, outer_intent_id = _request_object()
        if "invocation_id" not in payload:
            raise Refusal("harmonia-press-request-invalid")
        invocation_id = payload["invocation_id"]
        envelope_mode = "envelope" in payload
        if envelope_mode:
            command = _envelope_command(payload["envelope"], allowed_argv)
        else:
            if "argv" not in payload:
                raise Refusal("harmonia-press-request-invalid")
            command = payload["argv"]
            if not isinstance(command, list) or any(not isinstance(item, str) for item in command):
                raise Refusal("harmonia-press-argv-invalid")
            if len(command) == 3 and command[:2] == [_HARMONIA, "--envelope"]:
                try:
                    envelope = json.loads(command[2])
                except (ValueError, RecursionError):
                    raise Refusal("harmonia-press-envelope-invalid") from None
                command = _envelope_command(envelope, allowed_argv)
                envelope_mode = True
            elif not allowed_argv(command):
                raise Refusal("harmonia-press-argv-invalid")
        if not isinstance(invocation_id, str) or _INVOCATION_ID.fullmatch(invocation_id) is None:
            raise Refusal("harmonia-press-invocation-id-invalid")
        # Interactables share this runner, but do not consume intent IDs.
        if not envelope_mode and len(command) >= 2 and command[1] in ("update", "update-module"):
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
            *(["--no-block"] if detach else ["--wait", "--pipe"]),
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


def run_envelope(
    transition: str, *, flags: dict[str, Any], target: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run a staff-constructed intent and read its receipt, even on nonzero exit."""
    envelope = {
        "schema": "harmonia.command.v1",
        "intent_id": f"sbin-{uuid4()}",
        "transition": transition,
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": {} if target is None else target,
        "flags": flags,
    }
    binary = os.environ.get("HARMONIA_BIN") or _HARMONIA
    result = subprocess.run(
        [binary, "--envelope", json.dumps(envelope, separators=(",", ":"))],
        stdin=subprocess.DEVNULL, capture_output=True, check=False,
    )
    receipt = json.loads(result.stdout)
    if not isinstance(receipt, dict) or receipt.get("schema") != "harmonia.receipt.v1":
        raise ValueError("harmonia-receipt-invalid")
    return result.returncode, receipt
