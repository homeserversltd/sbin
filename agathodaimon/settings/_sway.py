"""Sway session and IPC helpers shared by settings."""
from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Mapping, Sequence

from agathodaimon.lib.owner_session import bounded_command as _bounded_command, select_backend, sway_argv as _sway_argv
from agathodaimon.settings.display import policy

if TYPE_CHECKING:
    from agathodaimon.settings import _shared


def _owner_uid():
    return backends._owner_uid()


def _owner_processes(name):
    return backends._owner_processes(name)


def _sway_socket_for(pid, uid):
    return backends._sway_socket_for(pid, uid)


def _parse_json_list(result):
    return backends._parse_json_list(result)


def _merge_kms_modes(connectors, kms):
    return backends._merge_kms_modes(connectors, kms)


def observe_sway(socket_path: str, kms: Mapping[str, Any] | None = None) -> dict[str, Any]:
    argv, runtime, _uid = _sway_argv(socket_path, ["-t", "get_outputs"])
    result = _bounded_command(argv, runtime=runtime, socket_path=socket_path)
    outputs, error = _parse_json_list(result)
    if error or outputs is None:
        return {"ok": False, "connectors": [], "signal": error or "sway-output-array-invalid"}
    normalized = policy.normalize_sway_outputs(outputs)
    return {"ok": True, "connectors": _merge_kms_modes(normalized, kms), "signal": None,
            "source": "sway-ipc", "preferred_exposed_by_sway": False}

def _escape_sway_name(name: str) -> str:
    if not name or len(name) > 256 or any(ord(character) < 0x20 for character in name):
        raise ValueError("invalid Sway output name")
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _sway_reload(receipt: _shared.Receipt) -> None:
    selected = backends.select_backend()
    if not selected:
        raise ValueError("sway-session-unavailable")
    socket = str(selected["socket"])
    argv, runtime, _ = backends._sway_argv(socket, ["reload"])
    result = backends._bounded_command(argv, runtime=runtime, socket_path=socket)
    receipt.commands.append({"argv": argv, "returncode": result.get("returncode")})
    try:
        responses = json.loads(result.get("stdout", ""))
    except (TypeError, json.JSONDecodeError):
        responses = []
    if not result.get("ok") or not isinstance(responses, list) or not responses or any(not isinstance(x, dict) or x.get("success") is not True for x in responses):
        raise ValueError("sway-reload-failed")


from agathodaimon.settings.display import backends

OWNER = backends.OWNER
COMMAND_TIMEOUT = backends.COMMAND_TIMEOUT
MAX_COMMAND_BYTES = backends.MAX_COMMAND_BYTES
