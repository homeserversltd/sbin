"""Direct same-host HTTP transport for Caduceus."""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
from urllib.parse import urlsplit

DEFAULT_STAFF_SOCKET = "/run/caduceus/staff.sock"


def staff_socket_path() -> str:
    return os.environ.get("CADUCEUS_STAFF_SOCKET") or DEFAULT_STAFF_SOCKET


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, *, timeout: float = 30.0):
        super().__init__("caduceus.local", timeout=timeout)
        self.socket_path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self.socket_path)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def open_local_caduceus_connection(*, timeout: float = 30.0, url_override: str | None = None) -> http.client.HTTPConnection:
    if not url_override:
        return UnixHTTPConnection(staff_socket_path(), timeout=timeout)
    if any(ord(char) <= 32 or ord(char) == 127 for char in url_override):
        raise ValueError("invalid local Caduceus URL")
    parsed = urlsplit(url_override)
    host = parsed.hostname or ""
    try:
        local = host == "localhost" or ipaddress.ip_address(host).is_loopback
        port = parsed.port
    except ValueError as error:
        raise ValueError("invalid local Caduceus URL") from error
    if (parsed.scheme not in ("http", "https") or not local or parsed.username is not None
            or parsed.password is not None or parsed.path or parsed.query or parsed.fragment
            or "?" in url_override or "#" in url_override or parsed.netloc.endswith(":")):
        raise ValueError("Caduceus URL must be a loopback origin")
    connection = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    return connection(host, port, timeout=timeout)


def request_local_caduceus(path: str, *, method: str = "GET", body=None, headers=None,
                            timeout: float = 30.0, max_bytes: int = 256 * 1024,
                            url_override: str | None = None) -> tuple[int, dict[str, str], bytes]:
    connection = open_local_caduceus_connection(timeout=timeout, url_override=url_override)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        with connection.getresponse() as response:
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read(max_bytes)
    finally:
        connection.close()
