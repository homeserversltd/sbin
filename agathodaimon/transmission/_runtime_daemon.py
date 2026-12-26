"""Transmission service control and daemon RPC."""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Sequence, cast

from agathodaimon._nidus import unit as nidus_unit

from ._runtime_core import (
    _CURL_REAP_RESERVE,
    IP,
    run,
    runtime_path,
    _scratch_root,
    TransmissionError,
    VPN_NAMESPACE,
)
from ._runtime_provider import (
    exported_credentials,
    _safe_diagnostic,
)

CURL = "/usr/bin/curl"
_CURL_PRE_REQUEST_CONNECTION_CODES = {5, 6, 7}


def _unit_command(action: str, name: str, *, timeout: float, step: str) -> subprocess.CompletedProcess[bytes]:
    # Preserve the scratch command mapping, byte output and step-specific
    # failures. Nidus supplies argv and returns the runner's result unchanged.
    def invoke(argv: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
        return run(list(argv), timeout=timeout, step=step)

    return cast(subprocess.CompletedProcess[bytes], nidus_unit.systemctl(
        action, name, text=False, timeout=timeout, runner=cast(nidus_unit.CommandRunner, invoke),
    ))


def unit_state(unit: str, *, step: str = "unit-state-readback") -> str:
    try:
        result = _unit_command("is-active", unit, timeout=30, step=step)
    except TransmissionError:
        raise TransmissionError("transmission-unit-state-unreadable", step) from None
    try:
        state = result.stdout.decode("utf-8").strip()
    except UnicodeDecodeError:
        raise TransmissionError("transmission-unit-state-unreadable", step) from None
    known = {"active", "reloading", "activating", "deactivating", "inactive",
             "failed", "unknown", "maintenance"}
    if state in known:
        return state
    if not state and result.returncode in {3, 4}:
        return "inactive"
    raise TransmissionError("transmission-unit-state-unreadable", step)


def unit_active(unit: str, *, step: str = "unit-state-readback") -> bool:
    return unit_state(unit, step=step) in {"active", "reloading"}


def start_unit(unit: str, step: str) -> None:
    result = _unit_command("start", unit, timeout=180, step=step)
    if result.returncode != 0:
        raise TransmissionError("transmission-unit-start-failed", step)
    if not unit_active(unit, step=step + "-readback"):
        raise TransmissionError("transmission-unit-start-readback-failed", step)


def stop_unit(unit: str, step: str) -> None:
    if not unit_active(unit, step=step + "-preflight"):
        return
    result = _unit_command("stop", unit, timeout=180, step=step)
    if result.returncode != 0:
        raise TransmissionError("transmission-unit-stop-failed", step)
    if unit_active(unit, step=step + "-readback"):
        raise TransmissionError("transmission-unit-stop-readback-failed", step)


def wait_unit_state(unit: str, desired: str, timeout: float, step: str) -> str:
    deadline = time.monotonic() + max(0.0, timeout)
    last_state = "unknown"
    while True:
        last_state = unit_state(unit, step=step)
        if last_state == desired:
            return last_state
        if time.monotonic() >= deadline:
            return last_state
        time.sleep(0.5)


def claim_notify_socket() -> str | None:
    """Take NOTIFY_SOCKET out of the environment so no child can claim the unit.

    A provider tunnel (openvpn) speaks sd_notify itself when it inherits the
    socket, sending READY=1 and MAINPID, which makes systemd supervise the
    tunnel instead of the hold.
    """
    return os.environ.pop("NOTIFY_SOCKET", None)


def notify_ready(address: str | None = None) -> None:
    if address is None:
        address = os.environ.get("NOTIFY_SOCKET")
    if not isinstance(address, str) or not address or "\x00" in address:
        raise TransmissionError("transmission-notify-socket-unavailable", "notify-ready")
    scratch = _scratch_root()
    if address.startswith("@"):
        if scratch is not None:
            raise TransmissionError("transmission-scratch-notify-socket-invalid", "notify-ready")
        target = "\x00" + address[1:]
    elif os.path.isabs(address):
        target = str(runtime_path(address))
    else:
        raise TransmissionError("transmission-notify-socket-invalid", "notify-ready")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            client.connect(target)
            client.sendall(b"READY=1\nSTATUS=provider tunnel and port binding ready\n")
    except OSError:
        raise TransmissionError("transmission-notify-send-failed", "notify-ready") from None


def _curl_config_value(key: str, value: str) -> str:
    if "\n" in value or "\r" in value or "\x00" in value:
        raise TransmissionError("transmission-rpc-request-invalid", "rpc-request")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'{key} = "{escaped}"\n'


def _curl_http(url: str, *, username: str | None = None, password: str | None = None,
               session_id: str | None = None, body: str | None = None,
               connect_to: str | None = None, ca_file: str | None = None,
               namespace: str | None = None, method: str | None = None,
               form: Mapping[str, str] | None = None,
               headers: Mapping[str, str] | None = None,
               timeout_s: int = 25,
               deadline: float | None = None,
               structured_transport_errors: bool = False,
               step: str = "http-request") -> tuple[int, dict[str, str], bytes]:
    cfg = "silent\nshow-error\ninclude\nmax-time = 15\n" + _curl_config_value("url", url)
    secret_values = [url]
    if username is not None and password is not None:
        cfg += "basic\n" + _curl_config_value("user", username + ":" + password)
        secret_values.extend((username, password, username + ":" + password))
    if session_id is not None:
        cfg += _curl_config_value("header", "X-Transmission-Session-Id: " + session_id)
        secret_values.append(session_id)
    if body is not None:
        cfg += _curl_config_value("header", "Content-Type: application/json")
        cfg += _curl_config_value("data", body)
        secret_values.append(body)
    if method is not None:
        cfg += _curl_config_value("request", method.upper())
    if form is not None:
        for key, value in form.items():
            cfg += _curl_config_value("data-urlencode", f"{key}={value}")
            secret_values.append(value)
    if headers is not None:
        for name, value in headers.items():
            cfg += _curl_config_value("header", f"{name}: {value}")
            secret_values.append(value)
    if connect_to is not None:
        cfg += _curl_config_value("connect-to", connect_to)
    if ca_file is not None:
        cfg += _curl_config_value("cacert", ca_file)
    command: list[str]
    if namespace is None:
        command = [CURL, "--config", "-"]
    else:
        command = [IP, "netns", "exec", namespace, CURL, "--config", "-"]
    run_timeout = timeout_s
    deadline_kwargs: dict[str, float] = {}
    if deadline is not None:
        max_time = min(15.0, deadline - time.monotonic() - _CURL_REAP_RESERVE)
        if max_time <= 0:
            raise TransmissionError("transmission-command-timeout", step,
                                    {"call": step, "curlError": "curl time budget exhausted"})
        cfg = cfg.replace("max-time = 15\n", f"max-time = {max_time}\n", 1)
        run_timeout = min(timeout_s, max_time)
        deadline_kwargs["deadline"] = deadline
    try:
        result = run(command, input_data=cfg.encode("utf-8"), timeout=run_timeout,
                     step=step, capture_stderr=True, **deadline_kwargs)
    except TransmissionError as failure:
        diagnostic = "curl timed out" if failure.signal_name == "transmission-command-timeout" else "curl unavailable"
        failure.detail.update({"call": step, "curlError": diagnostic})
        raise
    if result.returncode != 0:
        diagnostic = _safe_diagnostic(result.stderr, tuple(secret_values)) or f"curl exited {result.returncode}"
        detail: dict[str, Any] = {"call": step, "curlError": diagnostic}
        if structured_transport_errors and result.returncode in _CURL_PRE_REQUEST_CONNECTION_CODES:
            detail["_transport"] = {"class": "pre-request-connection",
                                     "curlExitCode": result.returncode}
        raise TransmissionError("transmission-http-request-failed", step, detail)
    try:
        response = result.stdout.decode("utf-8")
    except UnicodeError:
        raise TransmissionError("transmission-http-response-invalid", step,
                                {"call": step, "curlError": "response was not UTF-8"}) from None
    response_headers: dict[str, str] = {}
    status_code = 200
    body_text = response
    if "\r\n\r\n" in response or "\n\n" in response:
        header_text, body_text = re.split(r"\r?\n\r?\n", response, maxsplit=1)
        match = re.search(r"(?m)^HTTP/\S+\s+(\d{3})", header_text)
        if match:
            status_code = int(match.group(1))
        for line in header_text.splitlines()[1:]:
            name, sep, value = line.partition(":")
            if sep:
                response_headers[name.strip().lower()] = value.strip()
    return status_code, response_headers, body_text.encode("utf-8")


def rpc_call(port: int, method: str, arguments: dict[str, Any] | None = None,
             *, timeout_s: int = 25) -> dict[str, Any]:
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise TransmissionError("transmission-rpc-port-invalid", "rpc-request")
    body = json.dumps({"method": method, "arguments": arguments or {}}, separators=(",", ":"))
    with exported_credentials("transmission") as (username, password):
        url = f"http://127.0.0.1:{port}/transmission/rpc"
        status, headers, raw = _curl_http(url, username=username, password=password,
                                          body=body, namespace=VPN_NAMESPACE,
                                          timeout_s=timeout_s, step="transmission-rpc")
        if status == 409:
            session_id = headers.get("x-transmission-session-id")
            if not session_id:
                raise TransmissionError("transmission-rpc-session-id-missing", "rpc-session")
            status, _headers, raw = _curl_http(url, username=username, password=password,
                                               session_id=session_id, body=body,
                                               namespace=VPN_NAMESPACE, timeout_s=timeout_s,
                                               step="transmission-rpc-retry")
    if status != 200:
        raise TransmissionError("transmission-rpc-response-failed", "rpc-response")
    try:
        response = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-rpc-response-invalid", "rpc-response") from None
    if not isinstance(response, dict) or response.get("result") != "success" or not isinstance(response.get("arguments"), dict):
        raise TransmissionError("transmission-rpc-response-failed", "rpc-response")
    return response["arguments"]


def rpc_get_peer_port(port: int) -> int:
    arguments = rpc_call(port, "session-get")
    value = arguments.get("peer-port")
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise TransmissionError("transmission-peer-port-readback-invalid", "peer-port-readback")
    return value


def rpc_set_peer_port(port: int, peer_port: int) -> bool:
    rpc_call(port, "session-set", {"peer-port": peer_port})
    return rpc_get_peer_port(port) == peer_port


def wait_for_rpc_ready(port: int, timeout: float = 60) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.0, timeout)
    last_failure: TransmissionError | None = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining < 27 and last_failure is not None:
            raise TransmissionError("transmission-rpc-readiness-timeout", "settings-rpc-readiness",
                                    {"lastSignal": last_failure.signal_name})
        try:
            return rpc_call(port, "session-get", timeout_s=5)
        except TransmissionError as failure:
            last_failure = failure
            remaining = deadline - time.monotonic()
            if remaining < 27:
                raise TransmissionError("transmission-rpc-readiness-timeout", "settings-rpc-readiness",
                                        {"lastSignal": failure.signal_name}) from None
            time.sleep(min(1.0, max(0.0, remaining - 26)))


def rpc_set_download_settings(port: int, peer_port: int | None = None) -> dict[str, Any]:
    desired = {
        "download-dir": "/mnt/nas/downloads/complete/",
        "incomplete-dir": "/mnt/nas/downloads/incomplete/",
        "incomplete-dir-enabled": True,
    }
    if peer_port is not None:
        if isinstance(peer_port, bool) or not isinstance(peer_port, int) or not 1 <= peer_port <= 65535:
            raise TransmissionError("transmission-peer-port-invalid", "settings")
        desired["peer-port"] = peer_port
    rpc_call(port, "session-set", desired)
    observed = rpc_call(port, "session-get")
    readback = {key: observed.get(key) for key in desired}
    if readback != desired:
        raise TransmissionError("transmission-settings-readback-mismatch", "settings-readback")
    return readback


def rpc_rescan(port: int) -> dict[str, int]:
    """Re-add watched metainfo and relink existing data using Transmission RPC only."""
    watch_directory = Path("/mnt/nas/downloads/objectives")
    data_directories = (Path("/mnt/nas/downloads/complete"),
                        Path("/mnt/nas/downloads/incomplete"))
    added = 0
    if watch_directory.is_dir():
        try:
            entries = watch_directory.iterdir()
            for candidate in entries:
                if (".torrent" not in candidate.name or not candidate.is_file()
                        or candidate.is_symlink()):
                    continue
                response = rpc_call(port, "torrent-add", {"filename": str(candidate)})
                if "torrent-added" in response:
                    added += 1
        except OSError:
            raise TransmissionError("transmission-rescan-watch-read-failed", "rescan-watch") from None

    result = rpc_call(port, "torrent-get", {"fields": ["id", "name", "downloadDir"]})
    torrents = result.get("torrents")
    if not isinstance(torrents, list):
        raise TransmissionError("transmission-rescan-torrent-list-invalid", "rescan-list")
    relinked = 0
    for torrent in torrents:
        if not isinstance(torrent, Mapping):
            continue
        torrent_id = torrent.get("id")
        name = torrent.get("name")
        current = torrent.get("downloadDir")
        if (isinstance(torrent_id, bool) or not isinstance(torrent_id, int)
                or not isinstance(name, str) or not name or Path(name).name != name
                or name in {".", ".."}):
            continue
        for directory in data_directories:
            path = directory / name
            if path.exists():
                if str(directory) != current:
                    rpc_call(port, "torrent-set-location", {
                        "ids": [torrent_id], "location": str(directory), "move": False,
                    })
                    relinked += 1
                break
    return {"addedTorrentFiles": added, "relinkedTorrents": relinked}
