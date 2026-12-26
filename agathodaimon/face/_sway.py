"""Sway IPC transport and window focus, workspace, and fetch operations."""
from __future__ import annotations

import json
import socket
import struct
import subprocess
from typing import Any, Mapping

from agathodaimon.face._session import (
    FaceError, _benchmark_call, _require_string, owner_session_environment,
)


_SWAY_IPC_MAGIC = b"i3-ipc"
_SWAY_IPC_HEADER_SIZE = 14
_SWAY_IPC_MAX_REPLY_BYTES = 16 * 1024 * 1024
_SWAY_IPC_TIMEOUT_SECONDS = 8.0


def _sway_ipc_read_exact(connection: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise FaceError("swaymsg-query-failed")
        data.extend(chunk)
    return bytes(data)


def _sway_ipc_exchange(query_type: int, body: bytes, environment: Mapping[str, str]) -> bytes:
    socket_path = environment.get("SWAYSOCK")
    if not socket_path or "\x00" in socket_path or len(body) > _SWAY_IPC_MAX_REPLY_BYTES:
        raise FaceError("swaymsg-query-failed")
    try:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(_SWAY_IPC_TIMEOUT_SECONDS)
            connection.connect(socket_path)
            header = _SWAY_IPC_MAGIC + struct.pack("=II", len(body), query_type)
            connection.sendall(header + body)
            reply_header = _sway_ipc_read_exact(connection, _SWAY_IPC_HEADER_SIZE)
            if reply_header[:6] != _SWAY_IPC_MAGIC:
                raise FaceError("swaymsg-query-failed")
            reply_length, reply_type = struct.unpack("=II", reply_header[6:])
            if reply_type != query_type or reply_length > _SWAY_IPC_MAX_REPLY_BYTES:
                raise FaceError("swaymsg-query-failed")
            return _sway_ipc_read_exact(connection, reply_length)
        finally:
            connection.close()
    except FaceError:
        raise
    except (OSError, struct.error, ValueError):
        raise FaceError("swaymsg-query-failed")


def _sway_json(query: str, environment: Mapping[str, str]) -> Any:
    query_types = {"get_workspaces": 1, "get_outputs": 3, "get_tree": 4}
    query_type = query_types.get(query)
    if query_type is None:
        raise FaceError("swaymsg-query-failed")

    def exchange_and_parse() -> Any:
        response = _sway_ipc_exchange(query_type, b"", environment)
        try:
            return json.loads(response)
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            raise FaceError("swaymsg-json-invalid")

    return _benchmark_call(f"staff.act ipc {query}", exchange_and_parse)


def _sway_command(
    command: str, environment: Mapping[str, str], *, raw: bool = False,
) -> subprocess.CompletedProcess[str]:
    argv = ["swaymsg", *(["-r"] if raw else []), command]

    def exchange() -> tuple[subprocess.CompletedProcess[str], bool]:
        try:
            response = _sway_ipc_exchange(0, command.encode("utf-8"), environment)
        except FaceError as error:
            return subprocess.CompletedProcess(argv, 127, "", str(error)), False
        output = response.decode("utf-8", errors="replace")
        returncode = 0
        parsed = True
        try:
            replies = json.loads(response)
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            replies = None
            parsed = False
            returncode = 1
        if isinstance(replies, list) and any(
            isinstance(row, dict) and row.get("success") is False for row in replies
        ):
            returncode = 2
        completed = subprocess.CompletedProcess(argv, returncode, output, "")
        return completed, parsed and returncode == 0

    result = _benchmark_call(
        "staff.act ipc command", exchange,
        success=lambda value: isinstance(value, tuple) and len(value) == 2 and value[1] is True,
    )
    return result[0]


def focus(payload: dict[str, Any]) -> Mapping[str, Any]:
    direction = _require_string(payload, "direction", "face-focus-direction-required")
    if direction not in {"next", "prev"}:
        raise FaceError("face-focus-direction-invalid")
    environment, socket_source = owner_session_environment(
        discover=True, require_sway=True, prefer_direct_keys=("SWAYSOCK",),
    )
    tree = _sway_json("get_tree", environment)
    workspaces = _sway_json("get_workspaces", environment)
    outputs = _sway_json("get_outputs", environment)
    if not isinstance(workspaces, list) or not isinstance(outputs, list) or not isinstance(tree, dict):
        raise FaceError("swaymsg-response-shape-invalid")
    workspace_by_name = {row.get("name"): row for row in workspaces if isinstance(row, dict) and isinstance(row.get("name"), str)}
    active_outputs = {row.get("name") for row in outputs if isinstance(row, dict) and row.get("active") is True and isinstance(row.get("name"), str)}
    windows: list[dict[str, Any]] = []

    def walk(node: dict[str, Any], workspace: str | None = None, output: str | None = None) -> None:
        kind = node.get("type")
        if kind == "output":
            output = node.get("name") if isinstance(node.get("name"), str) else None
        elif kind == "workspace":
            workspace = node.get("name") if isinstance(node.get("name"), str) else None
        children = list(node.get("nodes") or []) + list(node.get("floating_nodes") or [])
        if kind == "con" and not children:
            props = node.get("window_properties") or {}
            app_id = node.get("app_id") or ""
            window_class = props.get("class") or ""
            row = workspace_by_name.get(workspace)
            scratch = node.get("scratchpad_state") not in (None, "", "none")
            is_client = bool(app_id or window_class or node.get("window") is not None)
            hidden_here = bool(row and row.get("visible") is True and node.get("visible") is False)
            con_id = node.get("id")
            if row and output in active_outputs and is_client and not scratch and not hidden_here and type(con_id) is int:
                number = row.get("num", -1)
                if type(number) is not int or number < 0:
                    number = 2**31 - 1
                rect = node.get("rect") or {}
                y, x = rect.get("y", 0), rect.get("x", 0)
                windows.append({
                    "id": con_id, "workspace": workspace, "workspace_num": number,
                    "output": output, "y": y if type(y) is int else 0,
                    "x": x if type(x) is int else 0, "focused": node.get("focused") is True,
                })
        for child in children:
            if isinstance(child, dict):
                walk(child, workspace, output)

    walk(tree)
    windows.sort(key=lambda row: (row["workspace_num"], row["workspace"], row["output"], row["y"], row["x"], row["id"]))
    if not windows:
        return {
            "ok": True, "firstMissingSignal": "none", "changed": False,
            "target": None, "socket_source": socket_source,
        }
    active_index = next((i for i, row in enumerate(windows) if row["focused"]), -1)
    if direction == "next":
        index = (active_index + 1) % len(windows)
    else:
        index = (active_index - 1) % len(windows) if active_index >= 0 else len(windows) - 1
    target = windows[index]
    actions = (
        f"focus output {json.dumps(target['output'])}",
        f"workspace {json.dumps(target['workspace'])}",
        f'[con_id="{target["id"]}"] focus',
    )
    for action in actions:
        result = _sway_command(action, environment)
        if result.returncode != 0:
            raise FaceError(
                "swaymsg-focus-failed", target=target,
                socket_source=socket_source,
            )
    return {
        "ok": True, "firstMissingSignal": "none", "changed": True,
        "target": target, "socket_source": socket_source,
    }


def workspace(payload: dict[str, Any]) -> Mapping[str, Any]:
    direction = _require_string(payload, "direction", "face-workspace-direction-required")
    if direction not in {"prev", "next"}:
        raise FaceError("face-workspace-direction-invalid")
    carry = payload.get("carry")
    if carry is None:
        carry = False
    elif type(carry) is not bool:
        raise FaceError("face-workspace-carry-invalid")
    ring = payload.get("ring")
    if ring is None:
        ring = []
    elif not isinstance(ring, list) or any(type(number) is not int for number in ring):
        raise FaceError("face-workspace-ring-invalid")
    ring = sorted(set(ring))
    environment, socket_source = owner_session_environment(
        discover=True, require_sway=True, prefer_direct_keys=("SWAYSOCK",),
    )
    workspaces = _sway_json("get_workspaces", environment)
    if not isinstance(workspaces, list):
        raise FaceError("face-workspace-workspaces-shape-invalid")
    focused = next((row for row in workspaces if isinstance(row, dict) and row.get("focused") is True), None)
    if focused is None:
        raise FaceError("face-workspace-focused-missing")
    previous = focused.get("num")
    if type(previous) is not int:
        raise FaceError("face-workspace-focused-num-invalid")
    ring = sorted(set(ring).union(
        row["num"] for row in workspaces
        if isinstance(row, dict) and type(row.get("num")) is int and row["num"] > 0
    ))
    if not ring:
        raise FaceError(
            "face-workspace-ring-empty", previous=previous, ring=ring,
            carry=carry, socket_source=socket_source,
        )
    try:
        index = ring.index(previous) if previous != -1 else 0
    except ValueError:
        index = 0
    offset = 1 if direction == "next" else -1
    target = ring[(index + offset) % len(ring)]
    commands = (
        [f"move container to workspace number {target}, workspace number {target}"]
        if carry else [f"workspace number {target}"]
    )
    refusal_context = {
        "target": target, "previous": previous, "ring": ring,
        "carry": carry, "socket_source": socket_source,
    }
    for command in commands:
        result = _sway_command(command, environment, raw=True)
        if result.returncode != 0:
            signal = "swaymsg-workspace-move-failed" if carry else "swaymsg-workspace-focus-failed"
            raise FaceError(signal, **refusal_context)
        try:
            response = json.loads(result.stdout)
        except (TypeError, UnicodeDecodeError, json.JSONDecodeError):
            raise FaceError("swaymsg-workspace-response-invalid", **refusal_context)
        if not isinstance(response, list) or not response or any(not isinstance(row, dict) for row in response):
            raise FaceError("swaymsg-workspace-response-invalid", **refusal_context)
        if any(row.get("success") is False or row.get("parse_error") is True for row in response):
            raise FaceError("swaymsg-workspace-command-refused", **refusal_context)
        if any(row.get("success") is not True for row in response):
            raise FaceError("swaymsg-workspace-response-invalid", **refusal_context)
    return {
        "ok": True, "firstMissingSignal": "none", "target": target,
        "previous": previous, "ring": ring, "carry": carry,
        "socket_source": socket_source,
    }


def fetch(payload: dict[str, Any]) -> Mapping[str, Any]:
    environment, socket_source = owner_session_environment(
        discover=True, require_sway=True, prefer_direct_keys=("SWAYSOCK",),
    )
    workspaces = _sway_json("get_workspaces", environment)
    if not isinstance(workspaces, list):
        raise FaceError("swaymsg-workspaces-shape-invalid")
    current = next((row for row in workspaces if isinstance(row, dict) and row.get("focused") is True), None)
    if current is None or not isinstance(current.get("name"), str):
        raise FaceError("sway-focused-workspace-missing")
    current_name = current["name"]
    workspace_names = {row.get("name") for row in workspaces if isinstance(row, dict) and isinstance(row.get("name"), str)}
    tree = _sway_json("get_tree", environment)
    if not isinstance(tree, dict):
        raise FaceError("swaymsg-tree-shape-invalid")
    windows: list[int] = []

    def walk(node: dict[str, Any], workspace: str | None = None) -> None:
        if node.get("type") == "workspace":
            workspace = node.get("name") if isinstance(node.get("name"), str) else None
        children = list(node.get("nodes") or []) + list(node.get("floating_nodes") or [])
        if node.get("type") == "con" and not children:
            props = node.get("window_properties") or {}
            app_id = node.get("app_id") or ""
            window_class = props.get("class") or ""
            scratch = node.get("scratchpad_state") not in (None, "", "none")
            is_client = bool(app_id or window_class or node.get("window") is not None)
            con_id = node.get("id")
            if workspace in workspace_names and workspace != current_name and is_client and not scratch and type(con_id) is int:
                windows.append(con_id)
        for child in children:
            if isinstance(child, dict):
                walk(child, workspace)

    walk(tree)
    moved: list[int] = []
    failure: str | None = None
    try:
        for con_id in windows:
            selector = f'[con_id="{con_id}"] move container to workspace {json.dumps(current_name)}'
            result = _sway_command(selector, environment)
            if result.returncode != 0:
                failure = "swaymsg-move-failed"
                break
            moved.append(con_id)
    finally:
        refocus = _sway_command(f"workspace {json.dumps(current_name)}", environment)
    if failure:
        raise FaceError(
            failure, moved_count=len(moved), requested_count=len(windows),
            refocus_ok=refocus.returncode == 0, socket_source=socket_source,
        )
    if refocus.returncode != 0:
        raise FaceError(
            "swaymsg-refocus-failed", moved_count=len(moved),
            requested_count=len(windows), socket_source=socket_source,
        )
    return {
        "ok": True, "firstMissingSignal": "none", "moved_count": len(moved),
        "requested_count": len(windows), "current_workspace": current_name,
        "socket_source": socket_source,
    }
