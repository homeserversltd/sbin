"""Bounded native Tailscale staff verbs and rollback-safe tailnet changes."""
from __future__ import annotations

import copy
import importlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass, replace
from io import StringIO
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from agathodaimon._envelope import (
    EnvelopeError, Request, appliance_runtime_path, attach, read, redact, redact_text,
)
from agathodaimon._nidus import unit
from agathodaimon._nidus.lock import household_config_held
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.run import popen as nidus_popen
from agathodaimon._nidus.write import WriteError, atomic_replace
from agathodaimon._nidus.write import write as write_transaction
from agathodaimon.carapace import normalize_profile
from agathodaimon._nidus.receipt_fields import nullable_signal

NOUN = "tailscale"
TAILSCALE = "/usr/bin/tailscale"
_TAILNET_INACTIVE_STATES = ("NeedsLogin", "Stopped", "NoState", "NeedsMachineAuth")
KEA_CONFIG = Path("/etc/kea/kea-dhcp4.conf")
UNBOUND_CONF_D = Path("/etc/unbound/unbound.conf.d")
UNBOUND_TS_NET_CONF = UNBOUND_CONF_D / "tailscale-ts-net.conf"
UNBOUND_TS_NET_CONTENT = (
    b'server:\n    domain-insecure: "ts.net"\n'
    b'forward-zone:\n    name: "ts.net."\n    forward-addr: 100.100.100.100\n'
)
NGINX = "/usr/sbin/nginx"
MAX_BYTES = 32 * 1024 * 1024
KEY_PATTERN = re.compile(r"^tskey-(auth|client)-[A-Za-z0-9-]+$")
NAME_PATTERN = re.compile(r"^[a-z0-9-]{1,63}$")
LOGIN_URL = re.compile(r"https://login\.tailscale\.com/[^\s\"'<>]+")
SECRET_MARKER = re.compile(r"tskey-", re.IGNORECASE)
SITES_AVAILABLE = Path("/etc/nginx/sites-available")
SITES_ENABLED = Path("/etc/nginx/sites-enabled")
NGINX_CONF_D = Path("/etc/nginx/conf.d")
TAILNET_BACKUP_REMAINDER = Path("var/lib/agathodaimon/tailscale/backups")


class Refused(ValueError):
    def __init__(self, signal: str):
        super().__init__(signal)
        self.signal = signal


class TransactionInterrupted(BaseException):
    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


@dataclass(frozen=True)
class Image:
    existed: bool
    mode: int = 0
    uid: int = 0
    gid: int = 0
    data: bytes | None = None

    @property
    def kind(self) -> str:
        if not self.existed:
            return "absent"
        if stat.S_ISLNK(self.mode):
            return "symlink"
        if stat.S_ISDIR(self.mode):
            return "directory"
        if stat.S_ISREG(self.mode):
            return "file"
        return "other"


def _receipt(action: str, ok: bool, signal_name: str = "none", *, observed: dict[str, Any] | None = None,
             could_change_to: Sequence[str] | None = (), attempt: str | dict[str, Any] | None = None,
             final_receipt: Any = None,
             mutation: bool = False, **fields: Any) -> dict[str, Any]:
    result = {
        "ok": ok,
        "action": action,
        "first_missing_signal": nullable_signal(signal_name),
        "mutation_performed": mutation,
        "observed": observed,
        "could_change_to": {"actions": list(could_change_to)} if could_change_to else None,
        "attempt": {"action": attempt} if isinstance(attempt, str) else attempt,
        "final_receipt": final_receipt,
    }
    if isinstance(final_receipt, dict):
        for key in ("connected", "loginUrl"):
            if key in final_receipt:
                result[key] = final_receipt[key]
    result.update(fields)
    return result


def _collect_token_values(value: Any, found: set[str]) -> None:
    if isinstance(value, str):
        if SECRET_MARKER.search(value):
            found.add(value)
    elif isinstance(value, Mapping):
        for key, child in value.items():
            _collect_token_values(key, found)
            _collect_token_values(child, found)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _collect_token_values(child, found)


def _scrub(value: Any) -> Any:
    """Erase every token-bearing string, including map keys and nested echoes."""
    secrets: set[str] = set()
    _collect_token_values(value, secrets)
    return _scrub_keys(redact(value, secrets=secrets), secrets)


def _scrub_keys(value: Any, secrets: set[str]) -> Any:
    if isinstance(value, Mapping):
        return {
            redact_text(key, secrets=secrets) if isinstance(key, str) else key:
            _scrub_keys(child, secrets)
            for key, child in value.items()
        }
    if isinstance(value, list):
        return [_scrub_keys(child, secrets) for child in value]
    return value


def _safe_request(request: Request) -> Request:
    value = _scrub(copy.deepcopy(request.value))
    payload = _scrub(copy.deepcopy(request.payload))
    raw = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    return replace(
        request,
        value=value,
        payload=payload,
        raw_envelope=raw,
        intent_id=_scrub(request.intent_id),
        transition=_scrub(request.transition),
        version=_scrub(request.version),
        timestamp=_scrub(request.timestamp),
    )


def _run_group(argv: Sequence[str], timeout: float, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return nidus_run(argv, input=stdin, timeout=timeout, encoding="utf-8", errors="replace", kill_group=True)


def _run(argv: Sequence[str], timeout: float, *, stdin: str | None = None) -> subprocess.CompletedProcess[str] | None:
    try:
        return _run_group(argv, timeout, stdin)
    except (OSError, subprocess.SubprocessError):
        return None


def _reload_nginx() -> subprocess.CompletedProcess[str] | None:
    try:
        return unit.reload_or_restart("nginx", runner=lambda argv: _run_group(argv, timeout=30))
    except (OSError, subprocess.SubprocessError):
        return None


def _status(timeout: float = 8) -> tuple[dict[str, Any] | None, str]:
    result = _run([TAILSCALE, "status", "--json", "--peers=false"], timeout)
    if result is None:
        return None, "tailscale-status-launch-or-timeout"
    if result.returncode != 0:
        return None, "tailscale-status-command-failed"
    if len(result.stdout.encode("utf-8", "replace")) > 1024 * 1024:
        return None, "tailscale-status-output-too-large"
    try:
        data = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError):
        return None, "tailscale-status-json-invalid"
    if not isinstance(data, dict):
        return None, "tailscale-status-shape-invalid"
    backend = data.get("BackendState")
    if backend == "Running":
        state, connected = "connected", True
    elif backend == "NeedsLogin":
        state, connected = "needs-login", False
    elif backend in {"Stopped", "NoState", "Starting", "NeedsMachineAuth"}:
        state, connected = "disconnected", False
    else:
        return None, "tailscale-status-state-unusable"
    node_value = data.get("Self")
    node: dict[str, Any] = node_value if isinstance(node_value, dict) else {}
    ips = node.get("TailscaleIPs")
    ip = next((item for item in ips if isinstance(item, str)), None) if isinstance(ips, list) else None
    current = data.get("CurrentTailnet")
    suffix = data.get("MagicDNSSuffix") or (current.get("MagicDNSSuffix") if isinstance(current, dict) else None)
    tailnet = suffix.strip().rstrip(".") if isinstance(suffix, str) else ""
    if tailnet.lower().endswith(".ts.net"):
        tailnet = tailnet[:-7].rstrip(".")
    if not tailnet or "@" in tailnet:
        tailnet = None
    login = data.get("AuthURL")
    match = LOGIN_URL.search(login) if isinstance(login, str) else None
    return {
        "status": state,
        "connected": connected,
        "loginUrl": match.group(0) if match else None,
        "interface": "tailscale0" if connected else None,
        "ip": ip,
        "tailnet": tailnet if isinstance(tailnet, str) else None,
        "backendState": backend,
    }, "none"


def _read_regular(path: Path, signal_name: str = "tailscale-config-unreadable") -> tuple[bytes, os.stat_result]:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as error:
        raise Refused(signal_name) from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            raise Refused("tailscale-config-invalid")
        pieces: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BYTES:
                raise Refused("tailscale-config-too-large")
            pieces.append(chunk)
        return b"".join(pieces), info
    finally:
        os.close(fd)


def _load_runtime_config(path: Path) -> tuple[dict[str, Any], bytes, os.stat_result]:
    try:
        info = os.lstat(path)
    except OSError as error:
        raise Refused("tailscale-config-canonical-unavailable") from error
    if stat.S_ISLNK(info.st_mode):
        raise Refused("tailscale-config-factory-selected")
    factory = appliance_runtime_path("factory")
    try:
        if os.path.samefile(path, factory):
            raise Refused("tailscale-config-factory-selected")
    except FileNotFoundError:
        pass
    except OSError as error:
        raise Refused("tailscale-config-selection-unreadable") from error
    raw, meta = _read_regular(path)
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise Refused("tailscale-config-invalid") from error
    if not isinstance(value, dict):
        raise Refused("tailscale-config-invalid")
    return value, raw, meta


def _cors(config: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    global_value = config.get("global")
    cors_value = global_value.get("cors") if isinstance(global_value, Mapping) else None
    origins_value = cors_value.get("allowed_origins") if isinstance(cors_value, Mapping) else None
    if not isinstance(cors_value, dict) or not isinstance(origins_value, list) or any(not isinstance(item, str) for item in origins_value):
        raise Refused("tailscale-config-cors-invalid")
    return cors_value, origins_value


def _origin_label(value: str) -> str | None:
    if ".ts.net" not in value.lower():
        return None
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError as error:
        raise Refused("tailscale-origin-invalid") from error
    labels = host.split(".")
    if len(labels) != 4 or labels[0] != "home" or labels[2:] != ["ts", "net"]:
        return None
    if not NAME_PATTERN.fullmatch(labels[1]):
        raise Refused("tailscale-origin-label-invalid")
    if not parsed.scheme or parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise Refused("tailscale-origin-invalid")
    return labels[1]


def _served_certificate_sans() -> set[str]:
    result = _run(["/usr/bin/openssl", "x509", "-in", "/etc/ssl/home.arpa/cert.pem", "-noout", "-ext", "subjectAltName"], 10)
    if result is None or result.returncode != 0:
        return set()
    return {item.strip()[4:] for item in result.stdout.replace("\n", ",").split(",") if item.strip().startswith("DNS:")}


def _declared_tailnet(config: Mapping[str, Any]) -> str:
    _cors_value, origins = _cors(config)
    for origin in origins:
        label = _origin_label(origin)
        if label is not None:
            return label
    raise Refused("tailscale-declared-tailnet-origin-missing")


def _home_routes() -> tuple[list[str], str]:
    try:
        text = KEA_CONFIG.read_text(encoding="utf-8")
        # Kea accepts shell, C++ and C-style comments outside JSON strings.
        text = re.sub(r'"(?:\\.|[^"\\])*"|//[^\n]*|\#[^\n]*|/\*[\s\S]*?\*/',
                      lambda match: match.group(0) if match.group(0).startswith('"') else ' ', text)
        config = json.loads(text)
        entries = config["Dhcp4"]["subnet4"]
        if not isinstance(entries, list):
            raise ValueError("invalid subnet4")
        networks = set()
        for entry in entries:
            try:
                network = ipaddress.ip_network(entry["subnet"], strict=False)
                if network.version == 4:
                    networks.add(str(network))
            except (KeyError, TypeError, ValueError):
                continue
        routes = sorted(networks)
        return routes, "none" if routes else "tailscale-home-route-unknown"
    except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError, RecursionError):
        return [], "tailscale-home-route-unknown"


def _preferences(*, client: bool = False) -> tuple[dict[str, Any] | None, str]:
    result = _run([TAILSCALE, "debug", "prefs"], 8)
    if result is None or result.returncode != 0 or len(result.stdout) > 1024 * 1024:
        return None, "tailscale-prefs-unreadable"
    try:
        prefs = json.loads(result.stdout)
        routes = prefs.get("AdvertiseRoutes")
        hostname = prefs.get("Hostname")
        corp_dns = prefs.get("CorpDNS")
        if not isinstance(prefs, dict) or (routes is not None and (not isinstance(routes, list) or any(not isinstance(x, str) for x in routes))) or not isinstance(hostname, str):
            raise ValueError("invalid preferences")
        if not isinstance(corp_dns, bool):
            raise ValueError("invalid DNS acceptance")
        result = {"advertiseRoutes": sorted(set(routes or [])), "hostname": hostname, "corpDNS": corp_dns}
        if client:
            if not isinstance(prefs.get("RouteAll"), bool):
                raise ValueError("invalid route acceptance")
            result["routeAll"] = prefs["RouteAll"]
        return result, "none"
    except (json.JSONDecodeError, ValueError, AttributeError):
        return None, "tailscale-prefs-invalid"


def _is_client_profile() -> bool:
    try:
        profile_data = json.loads(appliance_runtime_path("profile").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False  # Preserve the legacy HomeServer default.
    profile = normalize_profile(profile_data.get("profile")) if isinstance(profile_data, dict) else None
    if not isinstance(profile, str):
        raise ValueError("invalid profile")
    return bool(profile) and profile != "homeserver"


def _prepare_home(action: str, before: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        client = _is_client_profile()
    except (OSError, ValueError, UnicodeError, RecursionError):
        return None, _receipt(action, False, "tailscale-prefs-invalid", observed=before, attempt="read-profile")
    routes, route_signal = ([], "none") if client else _home_routes()
    prefs, signal_name = _preferences(client=client)
    if prefs is None:
        return None, _receipt(action, False, signal_name, observed=before, attempt="read-preferences")
    desired = {"advertiseRoutes": routes, "hostname": "" if client else "home", "corpDNS": False}
    if client:
        desired["routeAll"] = True
    up_flags = (["--accept-routes", "--advertise-routes=", "--hostname="] if client else
                ["--advertise-routes=" + ",".join(routes), "--hostname=home"])
    up_flags.append("--accept-dns=false")
    needs_change = prefs != desired
    observed = dict(before, preferences=prefs, homeRouteSignal=route_signal)
    if needs_change:
        result = _run([TAILSCALE, "set", *up_flags], 15)
        if result is None or result.returncode != 0:
            return None, _receipt(action, False, "tailscale-home-preferences-set-failed", observed=observed,
                                  could_change_to=["tailscaled home preferences"],
                                  attempt={"command": "tailscale set", "returnCode": result.returncode if result else None},
                                  final_receipt={"requestedPreferences": desired, "homeRouteSignal": route_signal},
                                  mutation=result is not None, changed=None)
        final_prefs, signal_name = _preferences(client=client)
        if final_prefs is None or final_prefs != desired:
            return None, _receipt(action, False, signal_name if final_prefs is None else "tailscale-home-preferences-mismatch",
                                  observed=observed, attempt="set-home-preferences", final_receipt={"preferences": final_prefs},
                                  mutation=True, changed=None if final_prefs is None else final_prefs != prefs)
    return {"observed": observed, "desired": desired, "routeSignal": route_signal, "changed": needs_change,
            "client": client, "upFlags": up_flags}, None


def _tailnet_label_from_url(value: str, *, origin: bool = False) -> str:
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower().rstrip(".")
        _port = parsed.port
    except ValueError as error:
        raise Refused("tailscale-tailnet-url-invalid") from error
    labels = host.split(".")
    if not parsed.scheme or not host or len(labels) < 4 or labels[-2:] != ["ts", "net"] or not NAME_PATTERN.fullmatch(labels[-3]):
        raise Refused("tailscale-tailnet-url-invalid")
    if origin and (parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise Refused("tailscale-tailnet-origin-invalid")
    return labels[-3]


def _rewrite_config(config: dict[str, Any], name: str) -> tuple[bytes, set[str]]:
    cors, origins = _cors(config)
    old: set[str] = set()
    rewritten: list[str] = []
    saw_tsnet = False
    new_origin = f"https://home.{name}.ts.net"
    for value in origins:
        if ".ts.net" in value.lower():
            old.add(_tailnet_label_from_url(value, origin=True))
            rewritten.append(new_origin)
            saw_tsnet = True
        else:
            rewritten.append(value)
    if not saw_tsnet:
        rewritten.append(new_origin)
    cors["allowed_origins"] = list(dict.fromkeys(rewritten))
    return (json.dumps(config, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), old


def _plan_runtime_config(path: Path, name: str) -> tuple[bytes, bytes, os.stat_result, str | None, set[str], bool]:
    config, raw, meta = _load_runtime_config(path)
    _cors_value, origins = _cors(config)
    prior = next((label for item in origins if (label := _origin_label(item)) is not None), None)
    if prior == name:
        return raw, raw, meta, prior, set(), False
    new_bytes, old = _rewrite_config(config, name)
    return raw, new_bytes, meta, prior, old, raw != new_bytes


def _image(path: Path) -> Image:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return Image(False)
    except OSError as error:
        raise Refused("tailscale-tailnet-snapshot-read-failed") from error
    if stat.S_ISLNK(info.st_mode):
        return Image(True, info.st_mode, info.st_uid, info.st_gid, os.fsencode(os.readlink(path)))
    if stat.S_ISDIR(info.st_mode):
        return Image(True, info.st_mode, info.st_uid, info.st_gid)
    if not stat.S_ISREG(info.st_mode):
        raise Refused("tailscale-tailnet-managed-seat-not-regular")
    data, current = _read_regular(path, "tailscale-tailnet-snapshot-read-failed")
    return Image(True, current.st_mode, current.st_uid, current.st_gid, data)


def _walk_tree(root: Path) -> list[Path]:
    result: list[Path] = []
    pending = [root]
    while pending:
        path = pending.pop()
        image = _image(path)
        result.append(path)
        if image.kind != "directory":
            continue
        try:
            children = sorted(path.iterdir(), key=lambda item: item.name)
        except OSError as error:
            raise Refused("tailscale-tailnet-directory-unreadable") from error
        pending.extend(reversed(children))
    return result


def _snapshot(paths: Sequence[Path], trees: Sequence[Path]) -> tuple[dict[Path, Image], dict[Path, list[str]]]:
    all_paths = set(paths)
    for tree in trees:
        all_paths.update(_walk_tree(tree))
    images = {path: _image(path) for path in all_paths}
    contents: dict[Path, list[str]] = {}
    for path, image in images.items():
        if image.kind == "directory":
            try:
                contents[path] = sorted(child.name for child in path.iterdir())
            except OSError as error:
                raise Refused("tailscale-tailnet-directory-unreadable") from error
    return images, contents


def _within(path: Path, roots: Sequence[Path]) -> bool:
    for root in roots:
        try:
            path.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def _legacy_tls_site_present() -> bool:
    try:
        entries = list(SITES_ENABLED.iterdir())
    except FileNotFoundError:
        return False
    except OSError as error:
        raise Refused("tailscale-tailnet-nginx-directory-unreadable") from error
    for entry in entries:
        try:
            target = entry.resolve(strict=True)
            if not stat.S_ISREG(target.stat().st_mode):
                continue
            data, _ = _read_regular(target, "tailscale-tailnet-nginx-config-unreadable")
        except OSError as error:
            raise Refused("tailscale-tailnet-nginx-config-unreadable") from error
        if b"/etc/ssl/home.arpa/cert.pem" in data:
            return True
    return False


def _nginx_sources() -> tuple[dict[Path, bytes], dict[Path, list[Path]], set[str]]:
    roots: list[Path] = []
    for directory in (SITES_AVAILABLE, NGINX_CONF_D):
        try:
            info = os.lstat(directory)
        except FileNotFoundError:
            continue
        except OSError as error:
            raise Refused("tailscale-tailnet-nginx-directory-unreadable") from error
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise Refused("tailscale-tailnet-nginx-directory-refused")
        roots.append(directory.resolve())
    files: dict[Path, bytes] = {}
    aliases: dict[Path, list[Path]] = {}
    names: set[str] = set()
    for directory in roots:
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError as error:
            raise Refused("tailscale-tailnet-nginx-directory-unreadable") from error
        for entry in entries:
            try:
                entry_info = os.lstat(entry)
                if stat.S_ISLNK(entry_info.st_mode):
                    try:
                        target = entry.resolve(strict=True)
                    except OSError:
                        continue
                    if not _within(target, roots):
                        continue
                    target_info = os.lstat(target)
                    if not stat.S_ISREG(target_info.st_mode):
                        continue
                    aliases.setdefault(target, []).append(entry)
                elif stat.S_ISREG(entry_info.st_mode):
                    target = entry
                else:
                    continue
                if target not in files:
                    image = _image(target)
                    if image.kind != "file" or image.data is None:
                        continue
                    files[target] = image.data
                    names.update(match.decode("ascii").lower() for match in re.findall(rb"(?i)(?<![A-Z0-9_.-])home\.([a-z0-9-]{1,63})\.ts\.net(?![A-Z0-9_.-])", image.data))
            except Refused:
                raise
            except OSError as error:
                raise Refused("tailscale-tailnet-nginx-config-unreadable") from error
    return files, aliases, names


def _rewrite_nginx(data: bytes, old_names: set[str], new_name: str) -> bytes:
    updated = data
    for old in sorted(old_names, key=len, reverse=True):
        pattern = re.compile(rb"(?i)(?<![A-Z0-9_.-])home\." + re.escape(old.encode("ascii")) + rb"\.ts\.net(?![A-Z0-9_.-])")
        updated = pattern.sub(f"home.{new_name}.ts.net".encode("ascii"), updated)
    return updated


def _nginx_plan(old_names: set[str], new_name: str) -> tuple[dict[Path, bytes], dict[Path, list[Path]], set[str]]:
    files, aliases, observed_names = _nginx_sources()
    all_old = set(old_names) | observed_names
    all_old.discard(new_name)
    plan: dict[Path, bytes] = {}
    for path, data in files.items():
        updated = _rewrite_nginx(data, all_old, new_name)
        if updated != data:
            plan[path] = updated
    affected_aliases = {target: sorted(aliases.get(target, []), key=str) for target in plan}
    return plan, affected_aliases, observed_names


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _replace_file(path: Path, temp: Path, data: bytes, image: Image, owned: set[Path] | None) -> None:
    # Reserve the exact seat listed in the transaction's rollback inventory.
    # Nidus owns its own private byte stage, so a collision here still refuses.
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if owned is not None:
        owned.add(temp)
    os.close(fd)
    atomic_replace(path, data, stat.S_IMODE(image.mode), (image.uid, image.gid), prefix=f"{temp.name}.")
    temp.unlink()
    _fsync_directory(path.parent)


def _atomic_write(path: Path, temp: Path, data: bytes, image: Image, owned: set[Path] | None = None) -> None:
    if image.kind != "file":
        raise Refused("tailscale-tailnet-write-seat-refused")
    _replace_file(path, temp, data, image, owned)


def _restore(path: Path, image: Image, restore_temp: Path | None = None, owned: set[Path] | None = None) -> None:
    current = _image(path)
    if current == image:
        return
    if not image.existed:
        if current.kind == "directory":
            path.rmdir()
        elif current.kind != "absent":
            path.unlink()
        if path.parent.is_dir():
            _fsync_directory(path.parent)
        return
    if image.kind == "symlink":
        if current.kind != "absent":
            path.unlink()
        os.symlink(os.fsdecode(image.data or b""), path)
        os.chown(path, image.uid, image.gid, follow_symlinks=False)
        _fsync_directory(path.parent)
        return
    if image.kind == "directory":
        if current.kind == "symlink" or current.kind == "file":
            path.unlink()
        if not path.exists():
            path.mkdir(mode=stat.S_IMODE(image.mode))
        os.chown(path, image.uid, image.gid)
        os.chmod(path, stat.S_IMODE(image.mode))
        return
    if image.kind != "file":
        raise Refused("tailscale-tailnet-rollback-seat-kind-invalid")
    if current.kind == "symlink" or current.kind == "directory":
        if current.kind == "directory":
            path.rmdir()
        else:
            path.unlink()
    if restore_temp is None:
        raise Refused("tailscale-tailnet-restore-temporary-unplanned")
    _replace_file(path, restore_temp, image.data or b"", image, owned)


def _house_ca_module() -> Any:
    return importlib.import_module("agathodaimon.lib.house_ca.index")


def _live_tailnet() -> tuple[str, str]:
    result = _run([TAILSCALE, "status", "--json", "--peers=false"], 8)
    try:
        if result is None or result.returncode != 0 or len(result.stdout) > 1024 * 1024:
            raise ValueError()
        status = json.loads(result.stdout)
    except (ValueError, TypeError, RecursionError):
        raise Refused("tailscale-tailnet-live-name-unavailable") from None
    backend = status.get("BackendState") if isinstance(status, dict) else None
    if backend in _TAILNET_INACTIVE_STATES:
        raise Refused("tailscale-tailnet-not-running")
    node = status.get("Self") if backend == "Running" else None
    host = node.get("DNSName") if isinstance(node, dict) else None
    if not isinstance(host, str) or not host.strip():
        raise Refused("tailscale-tailnet-live-name-unavailable")
    host = host.rstrip(".").lower()
    labels = host.split(".")
    if len(labels) != 4 or labels[2:] != ["ts", "net"] or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels[:2]
    ):
        raise Refused("tailscale-tailnet-live-name-unusable")
    return host, labels[1]


def _hestia_sites(ca: Any, live: str) -> list[dict[str, Any]]:
    sites: list[dict[str, Any]] = []
    try:
        if not NGINX_CONF_D.exists():
            return sites
        for path in sorted(NGINX_CONF_D.glob("agathodaimon-*.conf")):
            if not stat.S_ISREG(os.lstat(path).st_mode):
                continue
            raw, _ = _read_regular(path, "tailscale-tailnet-hestia-site-unreadable")
            text = re.sub(r"(?m)#.*$", "", raw.decode("utf-8"))
            ports = re.findall(r"\blisten\s+\*:(\d+)\s+ssl\s*;", text)
            if not ports:
                continue
            directives = re.findall(r"\bserver_name\s+([^;]+);", text)
            names = [directive.split() for directive in directives]
            certificates = set(re.findall(r"\bssl_certificate\s+[\"']?([^;\s\"']+)[\"']?\s*;", text))
            if not names or any(not item for item in names) or len({item[0] for item in names}) != 1 or len(certificates) != 1:
                raise ValueError()
            name = names[0][0].lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", name):
                raise ValueError()
            directory = ca.cert_dir()
            certificate = Path(certificates.pop())
            if ca._root() != Path("/") and certificate.is_absolute():
                rooted = ca._root() / str(certificate).lstrip("/")
                if rooted == directory / f"{name}.pem":
                    certificate = rooted
            if certificate != directory / f"{name}.pem":
                raise ValueError()
            leaf, key = directory / f"{name}.pem", directory / f"{name}.key.pem"
            if any(_image(path).kind not in {"absent", "file"} for path in (leaf, key, directory / "ca.srl")):
                raise ValueError()
            dns, ips = [name], []
            if leaf.exists():
                result = _run(["/usr/bin/openssl", "x509", "-in", str(leaf), "-noout", "-ext", "subjectAltName"], 10)
                if result is None or result.returncode != 0 or "Subject Alternative Name:" not in result.stdout:
                    raise ValueError()
                dns, ips = [], []
                for entry in result.stdout.split("\n", 1)[1].replace("\n", " ").split(","):
                    entry = entry.strip()
                    if entry.startswith("DNS:"):
                        dns.append(entry[4:].lower())
                    elif entry.startswith("IP Address:"):
                        ips.append(str(ipaddress.ip_address(entry[11:])))
                    else:
                        raise ValueError()
                dns = [item for item in dns if not item.endswith(".ts.net")]
                dns.append(name)
            dns = list(dict.fromkeys([*dns, live]))
            ips = list(dict.fromkeys(ips))
            standing = ca._standing_leaf(leaf, key, directory / "ca.pem", dns, ips, exact=True) is not None
            for port in ports:
                number = int(port)
                if not 1 <= number <= 65535:
                    raise ValueError()
                sites.append({"name": name, "port": number, "dns": dns, "ips": ips, "standing": standing, "leaf": leaf, "key": key})
        return sites
    except (OSError, UnicodeError, ValueError, IndexError, Refused) as error:
        raise Refused("tailscale-tailnet-hestia-site-unreadable") from error


def _hestia_readback(host: str, port: int, root: Path) -> bool:
    deadline = time.monotonic() + 8.0
    try:
        context = ssl.create_default_context(cafile=str(root))
    except (OSError, ssl.SSLError, ValueError):
        return False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=remaining) as raw:
                raw.settimeout(max(0.1, deadline - time.monotonic()))
                with context.wrap_socket(raw, server_hostname=host) as sock:
                    peer = sock.getpeercert()
        except (OSError, ssl.SSLError):
            peer = None
        except ValueError:
            return False
        if isinstance(peer, dict):
            sans = [value for kind, value in peer.get("subjectAltName", ()) if kind == "DNS"]
            if host in sans:
                return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        time.sleep(min(0.15, remaining))


def _certificate_module() -> Any:
    try:
        from agathodaimon.lib import cert_refresh as module
    except Exception as error:
        raise Refused("tailscale-tailnet-certificate-refresh-unavailable") from error
    if not callable(getattr(module, "prospective_mutable_inventory", None)) or not callable(getattr(module, "refresh_legacy_certificate", None)):
        raise Refused("tailscale-tailnet-certificate-refresh-unavailable")
    return module


def _image_if_regular(path: Path) -> Image:
    image = _image(path)
    if image.kind == "symlink":
        raise Refused("tailscale-tailnet-config-factory-selected")
    if image.kind not in {"absent", "file"}:
        raise Refused("tailscale-tailnet-config-seat-refused")
    return image


def _tls_readback(host: str, cert_path: Path) -> dict[str, Any] | None:
    deadline = time.monotonic() + 8.0
    try:
        context = ssl.create_default_context(cafile=str(cert_path))
        if hasattr(ssl, "VERIFY_X509_STRICT"):
            context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    except (OSError, ssl.SSLError, ValueError):
        return None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            with socket.create_connection(("127.0.0.1", 443), timeout=remaining) as raw:
                raw.settimeout(max(0.1, deadline - time.monotonic()))
                with context.wrap_socket(raw, server_hostname=host) as sock:
                    peer = sock.getpeercert()
        except (OSError, ssl.SSLError):
            peer = None
        if isinstance(peer, dict):
            sans = [value for kind, value in peer.get("subjectAltName", ()) if kind == "DNS"]
            if host in sans:
                return {"subjectAltNames": sans, "hostnameVerified": True}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        time.sleep(min(0.15, remaining))


def _signal_handlers(previous: dict[int, Any], state: dict[str, bool]) -> None:
    def handler(signum: int, _frame: Any) -> None:
        if not state["rolling_back"]:
            state["rolling_back"] = True
            raise TransactionInterrupted(signum)

    try:
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[signum] = signal.getsignal(signum)
            signal.signal(signum, handler)
    except (OSError, ValueError) as error:
        for signum, old in previous.items():
            signal.signal(signum, old)
        raise Refused("tailscale-tailnet-signal-handler-unavailable") from error
    except BaseException:
        for signum, old in previous.items():
            signal.signal(signum, old)
        raise


def _current_tree_paths(trees: Sequence[Path]) -> set[Path]:
    result: set[Path] = set()
    for tree in trees:
        if _image(tree).kind == "directory":
            result.update(_walk_tree(tree))
    return result


def _tailnet(name: str, dry_run: bool = False) -> dict[str, Any]:
    if type(dry_run) is not bool:
        return _receipt("tailnet", False, "tailscale-tailnet-dry-run-invalid", attempt="validate-dry-run", dry_run=False)
    prior_tailnet: str | None = None
    try:
        live_name, normalized = _live_tailnet()
    except Refused as error:
        return _receipt("tailnet", False, error.signal, observed={"nameSupplied": bool(name)},
                        attempt="read-live-name", priorTailnet=None, newTailnet=None,
                        changedFiles=[], attemptedFiles=[], subjectAltNames=[], dry_run=dry_run)
    if not isinstance(name, str) or (name and name.lower() != normalized):
        return _receipt("tailnet", False, "tailscale-tailnet-name-mismatch",
                        observed={"typedName": name, "liveTailnet": normalized, "liveName": live_name},
                        attempt="compare-live-name", priorTailnet=None, newTailnet=normalized,
                        changedFiles=[], attemptedFiles=[], subjectAltNames=[], dry_run=dry_run)
    config_path = appliance_runtime_path("config")
    config_lock = None
    try:
        if not dry_run:
            config_lock = household_config_held(blocking=False)
            config_lock.__enter__()
    except OSError:
        return _receipt("tailnet", False, "tailscale-tailnet-config-lock-unavailable",
                        observed={"configPath": str(config_path)}, attempt="serialize-config-transaction",
                        priorTailnet=None, newTailnet=normalized, changedFiles=[], attemptedFiles=[], subjectAltNames=[], dry_run=dry_run)

    images: dict[Path, Image] = {}
    directory_contents: dict[Path, list[str]] = {}
    tree_roots: list[Path] = []
    restore_temps: dict[Path, Path] = {}
    staging_paths: set[Path] = set()
    owned_staging_paths: set[Path] = set()
    planned_paths: list[Path] = []
    attempted: list[str] = []
    owned_changed_paths: set[Path] = set()
    changed_files: list[str] = []
    aliases_for_changed: dict[Path, list[Path]] = {}
    native_inventory: dict[str, Any] = {}
    sans: list[str] = []
    stage = "preflight"
    stages: list[str] = []
    write_started = False
    trust_update_attempted = False
    signal_previous: dict[int, Any] = {}
    signal_state: dict[str, bool] | None = None
    observed: dict[str, Any] = {"configPath": str(config_path), "normalizedName": normalized, "liveName": live_name}
    native_module: Any = None
    ca: Any = None
    ca_lock: Any = None
    sites: list[dict[str, Any]] = []
    site_results: list[dict[str, Any]] = []

    def public_paths(paths: Sequence[str]) -> list[str]:
        return [path for path in paths if ".key" not in Path(path).name]

    def make_receipt(ok: bool, signal_name: str = "none", *, attempt: str | dict[str, Any] | None = None,
                     final_receipt: Any = None,
                     mutation: bool = False, changed: Sequence[str] = (), **extra: Any) -> dict[str, Any]:
        return _receipt(
            "tailnet", ok, signal_name, observed=observed, could_change_to=public_paths(attempted),
            attempt=attempt, final_receipt=final_receipt, mutation=mutation,
            priorTailnet=prior_tailnet, newTailnet=normalized, liveName=live_name, hestiaSites=site_results,
            dry_run=dry_run,
            changedFiles=sorted(set(public_paths(changed))), attemptedFiles=sorted(set(public_paths(attempted))),
            subjectAltNames=sans,
            nginxAliases={str(path): [str(alias) for alias in aliases_for_changed.get(path, [])] for path in sorted(aliases_for_changed, key=str)},
            **extra,
        )

    def rollback(failed_signal: str, failed_stage: str) -> dict[str, Any]:
        errors: list[str] = []
        if signal_state is not None:
            signal_state["rolling_back"] = True
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            try:
                signal.signal(signum, signal.SIG_IGN)
            except (OSError, ValueError):
                errors.append("signal-mask-failed")
        try:
            try:
                current_paths = _current_tree_paths(tree_roots)
            except Exception:
                current_paths = set()
                errors.append("tailscale-tailnet-rollback-inventory-read-failed")
            original_paths = set(images)
            extras = current_paths - original_paths if trust_update_attempted else set()
            for path in sorted(extras, key=lambda item: (-len(item.parts), str(item))):
                try:
                    image = _image(path)
                    if image.kind == "directory":
                        path.rmdir()
                    elif image.kind != "absent":
                        path.unlink()
                except Exception:
                    errors.append("tailscale-tailnet-transaction-created-seat-remove-failed")
            for path in sorted(owned_staging_paths, key=str):
                try:
                    if _image(path).kind in {"file", "symlink"}:
                        path.unlink()
                except Exception:
                    errors.append("tailscale-tailnet-temporary-cleanup-failed")
            regular = [path for path, image in images.items() if image.kind == "file"]
            symlinks = [path for path, image in images.items() if image.kind == "symlink"]
            directories = [path for path, image in images.items() if image.kind == "directory"]
            absent = [path for path, image in images.items() if not image.existed]
            for path in sorted(directories, key=lambda item: (len(item.parts), str(item))):
                try:
                    _restore(path, images[path])
                except Exception:
                    errors.append("tailscale-tailnet-directory-restore-failed")
            for path in sorted(regular + symlinks, key=str):
                original = images[path]
                try:
                    _restore(path, original, restore_temps.get(path), owned=owned_staging_paths)
                except Exception:
                    errors.append("tailscale-tailnet-file-restore-failed")
            for path in sorted(absent, key=lambda item: (-len(item.parts), str(item))):
                if path not in owned_changed_paths:
                    continue
                try:
                    _restore(path, images[path])
                except Exception:
                    errors.append("tailscale-tailnet-created-seat-remove-failed")
            for path in sorted(directories, key=lambda item: (-len(item.parts), str(item))):
                try:
                    _restore(path, images[path])
                except Exception:
                    errors.append("tailscale-tailnet-directory-restore-failed")
            for path in sorted(owned_staging_paths, key=str):
                try:
                    if _image(path).kind in {"file", "symlink"}:
                        path.unlink()
                except Exception:
                    errors.append("tailscale-tailnet-temporary-cleanup-failed")
        except Exception:
            errors.append("tailscale-tailnet-rollback-inventory-failed")
        test = _run([NGINX, "-t"], 20)
        reload = _reload_nginx()
        reload_ok = reload is not None and reload.returncode == 0
        if not reload_ok:
            errors.append("tailscale-tailnet-nginx-rollback-reload-failed")
        try:
            current_paths = _current_tree_paths(tree_roots)
            extra_paths = current_paths - set(images)
            mismatches: list[str] = [str(path) for path in extra_paths]
            for path, original in images.items():
                try:
                    if _image(path) != original:
                        mismatches.append(str(path))
                except Exception:
                    mismatches.append(str(path))
            for directory, names in directory_contents.items():
                try:
                    current = sorted(child.name for child in directory.iterdir())
                    if current != names:
                        mismatches.append(str(directory))
                except OSError:
                    mismatches.append(str(directory))
        except Exception:
            mismatches = ["final-readback-failed"]
        mismatches = sorted(set(mismatches))
        if mismatches:
            errors.append("tailscale-tailnet-final-readback-mismatch")
        good = not errors and not mismatches and test is not None and test.returncode == 0 and reload_ok
        return make_receipt(
            False,
            failed_signal if good else "tailscale-tailnet-rollback-failed",
            attempt={"stages": stages, "failed_stage": failed_stage, "rollback": "restored" if good else "failed",
                     "rollbackFailures": sorted(set(errors)), "nginxTestReturnCode": test.returncode if test else None,
                     "nginxReloadReturnCode": reload.returncode if reload else None},
            final_receipt={"declaredTailnet": prior_tailnet if good else normalized, "changedFiles": public_paths(mismatches),
                   "rollbackComplete": good},
            mutation=write_started,
            changed=mismatches,
        )

    try:
        ca = _house_ca_module()
        if not dry_run:
            ca_lock = ca.house_ca_lock()
            try:
                ca_lock.__enter__()
            except (OSError, RuntimeError):
                ca_lock = None
                raise Refused("tailscale-tailnet-house-ca-lock-unavailable") from None
        sites = _hestia_sites(ca, live_name)
        pure_hestia = bool(sites) and not _legacy_tls_site_present()
        site_results = [{"name": site["name"], "port": site["port"],
                         "leaf": ("standing" if dry_run else "kept") if site["standing"] else "pending"} for site in sites]
        if sites and (not (ca.cert_dir() / "ca.pem").is_file() or
                      not (ca.cert_dir() / "ca.key.pem").is_file() or
                      not ca._root_valid(ca.cert_dir() / "ca.pem", ca.cert_dir() / "ca.key.pem")):
            raise Refused("tailscale-tailnet-house-ca-unavailable")
        raw_config, new_config_bytes, config_meta, prior_tailnet, config_old_names, config_changed = _plan_runtime_config(config_path, normalized)
        observed.update({"configReadable": True, "declaredTailnet": prior_tailnet})

        nginx_plan, aliases_for_changed, nginx_names = _nginx_plan(config_old_names, normalized)
        nginx_plan = {path: data for path, data in nginx_plan.items()
                      if not (path.parent == NGINX_CONF_D and path.name.startswith("agathodaimon-") and path.suffix == ".conf")}
        aliases_for_changed = {path: value for path, value in aliases_for_changed.items() if path in nginx_plan}
        all_old_names = set(config_old_names) | set(nginx_names)
        observed["priorTailnets"] = sorted(all_old_names)
        native_module = _certificate_module()
        native_inventory = native_module.prospective_mutable_inventory(normalized)
        sans = list(native_inventory.get("subjectAltNames", []))
        if dry_run:
            served = [] if pure_hestia else sorted(_served_certificate_sans())
            nginx_files, _aliases, _names = _nginx_sources()
            observed["oldSide"] = {
                "runtimeConfig": {"path": str(config_path), "verdict": "pending" if config_changed else "standing"},
                "nginxFiles": [{"path": str(path), "verdict": "pending" if path in nginx_plan else "standing"}
                               for path in sorted(nginx_files, key=str)
                               if not (path.parent == NGINX_CONF_D and path.name.startswith("agathodaimon-") and path.suffix == ".conf")],
                "servedCertificate": {"names": served, "verdict": "not-applicable" if pure_hestia else "standing" if f"home.{normalized}.ts.net" in served else "pending"},
            }
            return make_receipt(True, attempt={"stages": ["read-live-name", "plan-old-side", "inspect-hestia-leaves"]},
                                final_receipt={"declaredTailnet": prior_tailnet,
                                       "certificateRefreshed": False, "nginxReloaded": False}, mutation=False)
        old_current = (prior_tailnet == normalized and not config_changed and not nginx_plan
                       and (pure_hestia or f"home.{normalized}.ts.net" in _served_certificate_sans()))
        if old_current and all(site["standing"] for site in sites):
            observed["unchangedAcrossConfigNginxCertificate"] = True
            return make_receipt(True, attempt="unchanged-declared-tailnet-no-op",
                                final_receipt={"declaredTailnet": prior_tailnet, "changedFiles": [],
                                       "certificateRefreshed": False, "nginxReloaded": False},
                                mutation=False, changed=[], attempted=[])
        try:
            shutil.rmtree(runtime_root() / TAILNET_BACKUP_REMAINDER)
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            print("tailscale: could not remove legacy backup remainder", file=sys.stderr)
        if not sans or not all(isinstance(item, str) for item in sans):
            raise Refused("tailscale-tailnet-certificate-inventory-invalid")
        tree_roots = [Path(item) for item in native_inventory.get("trees", [])]
        native_paths = [Path(item) for item in native_inventory.get("paths", [])]
        transaction_id = uuid.uuid4().hex
        config_temp = config_path.with_name(f".{config_path.name}.tailscale-{transaction_id}.tmp")
        planned_paths = [config_path, config_temp, *native_paths]
        if sites:
            planned_paths.append(ca.cert_dir() / "ca.srl")
            for site in sites:
                planned_paths.extend((site["leaf"], site["key"]))
                csr = ca.cert_dir() / f'{site["name"]}.csr.pem'
                cnf = ca.cert_dir() / f'.{site["name"]}.cnf'
                if _image(csr).kind != "absent" or _image(cnf).kind != "absent":
                    raise Refused("tailscale-tailnet-hestia-temporary-seat-exists")
                planned_paths.extend((csr, cnf))
        for target in nginx_plan:
            planned_paths.append(target)
            for alias in aliases_for_changed.get(target, []):
                planned_paths.append(alias)
            planned_paths.append(target.with_name(f".{target.name}.tailscale-{transaction_id}.tmp"))
        planned_paths.extend((config_path.parent,))
        planned_paths.extend(path.parent for path in tuple(planned_paths) if path.parent != Path("/"))
        for path in tuple(planned_paths):
            if path.name.endswith(f".tailscale-{transaction_id}.tmp"):
                staging_paths.add(path)
        for path in native_paths:
            if path.name.endswith(".new") or path.name.endswith(".cnf") or path.name.endswith(".restore"):
                staging_paths.add(path)
        images, directory_contents = _snapshot(planned_paths, tree_roots)
        for path in staging_paths:
            kind = images.get(path, Image(False)).kind
            if kind in {"file", "symlink"}:
                # A prior killed run left one of this verb's own staging names behind.
                path.unlink()
                images[path] = Image(False)
            elif kind != "absent":
                raise Refused("tailscale-tailnet-temporary-seat-exists")
        for target, image in tuple(images.items()):
            if image.kind != "file":
                continue
            temp = target.with_name(f".{target.name}.tailscale-restore-{transaction_id}.tmp")
            if temp in images and images[temp].kind != "absent":
                raise Refused("tailscale-tailnet-restore-temporary-exists")
            if _image(temp).kind != "absent":
                raise Refused("tailscale-tailnet-restore-temporary-exists")
            restore_temps[target] = temp
            planned_paths.append(temp)
            images[temp] = Image(False)
            staging_paths.add(temp)
        for path in restore_temps.values():
            if images.get(path, Image(False)).kind != "absent":
                raise Refused("tailscale-tailnet-restore-temporary-exists")
        observed.update({"prospectiveSeatCount": len(images), "trustUpdater": native_inventory.get("updater", {}).get("program") if isinstance(native_inventory.get("updater"), Mapping) and native_inventory.get("updater", {}).get("enabled") else "not-needed"})
        signal_state = {"rolling_back": False}
        _signal_handlers(signal_previous, signal_state)

        if config_changed:
            stages.append("write-config")
            stage = "write-config"
            write_started = True
            attempted.append(str(config_path))
            _atomic_write(config_path, config_temp, new_config_bytes, images[config_path], owned_staging_paths)
            changed_files.append(str(config_path))
        for target, data in sorted(nginx_plan.items(), key=lambda pair: str(pair[0])):
            if "rewrite-nginx" not in stages:
                stages.append("rewrite-nginx")
            stage = "rewrite-nginx"
            image = images[target]
            temp = target.with_name(f".{target.name}.tailscale-{transaction_id}.tmp")
            write_started = True
            attempted.append(str(target))
            _atomic_write(target, temp, data, image, owned_staging_paths)
            changed_files.append(str(target))
            changed_files.extend(str(alias) for alias in aliases_for_changed.get(target, []))
        if not old_current:
            stages.append("native-certificate-refresh")
            stage = "refresh-legacy-certificate"
            write_started = True

            def mark_trust_update() -> None:
                nonlocal trust_update_attempted
                trust_update_attempted = True

            def mark_native_path(path: Path) -> None:
                owned_changed_paths.add(path)
                attempted.append(str(path))

            certificate = native_module.refresh_legacy_certificate(on_trust_update=mark_trust_update, on_path_change=mark_native_path)
            if isinstance(certificate, dict):
                attempted.extend(item for item in certificate.get("writtenPaths", []) if isinstance(item, str))
            if not isinstance(certificate, dict) or certificate.get("ok") is not True:
                signal_name = nullable_signal(certificate.get("first_missing_signal")) if isinstance(certificate, dict) else None
                raise Refused(signal_name if isinstance(signal_name, str) and signal_name != "none" else "tailscale-tailnet-certificate-refresh-failed")
            changed_files.extend(item for item in certificate.get("writtenPaths", []) if isinstance(item, str))
        stage = "hestia-leaves"
        if sites:
            stages.append("hestia-leaves")
        issued: dict[str, bool] = {}
        for site in sites:
            identity = site["name"]
            if identity not in issued:
                if not site["standing"]:
                    write_started = True
                    owned_changed_paths.update((site["leaf"], site["key"], ca.cert_dir() / "ca.srl",
                                                ca.cert_dir() / f'{identity}.csr.pem', ca.cert_dir() / f'.{identity}.cnf'))
                    result = ca.issue_leaf(identity, site["dns"], site["ips"], exact=True)
                    if not isinstance(result, dict) or result.get("ok") is not True:
                        raise Refused("tailscale-tailnet-hestia-issue-failed")
                    issued[identity] = bool(result.get("changed"))
                else:
                    issued[identity] = False
            for row in site_results:
                if row["name"] == identity:
                    row["leaf"] = "re-issued" if issued[identity] else "kept"
        stage = "nginx-validation"
        stages.append("nginx-test")
        tested = _run([NGINX, "-t"], 20)
        if tested is None or tested.returncode != 0:
            raise Refused("tailscale-tailnet-nginx-validation-failed")
        stage = "nginx-reload"
        stages.append("nginx-reload")
        reloaded = _reload_nginx()
        if reloaded is None or reloaded.returncode != 0:
            raise Refused("tailscale-tailnet-nginx-reload-failed")
        if not pure_hestia:
            stage = "tls-readback"
            stages.append("tls-readback")
            identity = f"home.{normalized}.ts.net"
            tls = _tls_readback(identity, Path("/etc/ssl/home.arpa/cert.pem"))
            if tls is None or tls.get("hostnameVerified") is not True or identity not in tls.get("subjectAltNames", []):
                raise Refused("tailscale-tailnet-nginx-tls-readback-failed")
        stage = "hestia-readback"
        if sites:
            stages.append("hestia-readback")
        for site in sites:
            if not _hestia_readback(live_name, site["port"], ca.cert_dir() / "ca.pem"):
                raise Refused("tailscale-tailnet-hestia-readback-failed")
        current_paths = _current_tree_paths(tree_roots)
        extras = current_paths - set(images)
        for path in extras:
            changed_files.append(str(path))
        for path, original in images.items():
            if _image(path) != original:
                changed_files.append(str(path))
        return make_receipt(
            True,
            attempt={"stages": stages},
            final_receipt={"declaredTailnet": normalized, "subjectAltNames": sans, "changedFiles": sorted(set(public_paths(changed_files))),
                   "nginxReloaded": True, "tlsHostnameVerified": True,
                   "certificateRefreshed": not old_current, "hestiaPortsVerified": len(sites)},
            mutation=write_started,
            changed=changed_files,
            transactionId=transaction_id,
        )
    except BaseException as error:
        if isinstance(error, TransactionInterrupted):
            failed_signal = f"tailscale-tailnet-interrupted-{signal.Signals(error.signum).name.lower()}"
        elif isinstance(error, Refused) or isinstance(getattr(error, "signal", None), str):
            failed_signal = error.signal
        else:
            failed_signal = f"tailscale-tailnet-{stage}-failed"
        if write_started and images:
            return rollback(failed_signal, stage)
        return make_receipt(
            False, failed_signal,
            attempt={"failed_stage": stage, "rollback": "not-needed-before-first-write"},
            final_receipt={"declaredTailnet": prior_tailnet, "changedFiles": []},
            mutation=False, changed=[],
        )
    finally:
        if signal_state is not None:
            signal_state["rolling_back"] = True
        for signum, old_handler in signal_previous.items():
            try:
                signal.signal(signum, old_handler)
            except (OSError, ValueError):
                pass
        try:
            if ca_lock is not None:
                ca_lock.__exit__(None, None, None)
        finally:
            if config_lock is not None:
                config_lock.__exit__(None, None, None)


def _status_receipt() -> dict[str, Any]:
    value, signal_name = _status()
    if value is None:
        return _receipt("status", False, signal_name,
                        observed={"source": "tailscale status --json --peers=false"}, attempt="read-status")
    declared: str | None = None
    declared_signal = "none"
    try:
        config, _raw, _meta = _load_runtime_config(appliance_runtime_path("config"))
        declared = _declared_tailnet(config)
    except Refused as error:
        # A body that declares no tailnet still reports its live state.
        declared_signal = error.signal
    value["declaredTailnet"] = declared
    value["declaredTailnetSignal"] = declared_signal
    prefs, prefs_signal = _preferences()
    value["preferences"] = prefs
    value["preferencesSignal"] = prefs_signal
    return _receipt("status", True, observed={"backendState": value["backendState"], "liveTailnet": value.get("tailnet"), "declaredTailnet": declared},
                    attempt="read-live-and-declared-tailnet", final_receipt=value)


def _start_up(up_flags: list[str], prior_login_url: str | None) -> subprocess.CompletedProcess[str] | None:
    """Observe the daemon while owning and reaping the waiting CLI group."""
    argv = [TAILSCALE, "up", "--timeout=12s", *up_flags]
    try:
        with tempfile.TemporaryFile() as output:
            proc = nidus_popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True)
            try:
                deadline = time.monotonic() + 15
                while True:
                    try:
                        proc.wait(timeout=0.25)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    live, _ = _status(2)
                    captured = os.pread(output.fileno(), 1024 * 1024, 0).decode("utf-8", "replace")
                    live_url = live.get("loginUrl") if live is not None else None
                    fresh_url = bool(live_url) and (not prior_login_url or live_url != prior_login_url)
                    ready = live is not None and (live["connected"] or
                            (live["status"] == "needs-login" and (fresh_url or LOGIN_URL.search(captured))))
                    if ready:
                        if live["connected"]:
                            try:
                                proc.wait(timeout=1.0)
                            except subprocess.TimeoutExpired:
                                pass
                        break
                    if time.monotonic() >= deadline:
                        break
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        proc.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        pass
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                proc.wait()
            output.seek(0)
            text = output.read(1024 * 1024).decode("utf-8", "replace")
            return subprocess.CompletedProcess(argv, proc.returncode, text, "")
    except (OSError, subprocess.SubprocessError):
        return None


def _sync_unbound_ts_net(enabled: bool) -> dict[str, Any]:
    if not UNBOUND_CONF_D.is_dir():
        return {"status": "skipped", "changed": False}

    path = UNBOUND_TS_NET_CONF
    candidate = UNBOUND_TS_NET_CONTENT if enabled else None
    idle = {"status": "unchanged" if enabled else "absent", "changed": False}
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return {"status": "not-regular", "changed": False}
        if enabled and _read_regular(path)[0] == candidate:
            return idle
    except FileNotFoundError:
        if not enabled:
            return idle
    except (OSError, Refused):
        return {"status": "read-failed", "changed": False}

    def verify():
        checkconf = shutil.which("unbound-checkconf") or shutil.which("unbound-checkconf", path="/usr/sbin")
        if checkconf is not None:
            result = _run([checkconf], 15)
            if result is None or result.returncode != 0:
                raise ValueError("unbound-checkconf failed")

    # The shared writer atomically replaces the file and restores bytes and
    # metadata on verification failure. Reload only after verification passes.
    try:
        parts = write_transaction([{"path": path, "candidate": candidate, "mode": 0o644}], verify=verify)
    except WriteError as error:
        if error.restore_errors:
            return {"status": "rollback-failed", "changed": True}
        phase_signal = error.parts["final_receipt"]["first_missing_signal"]
        status = "checkconf-failed" if phase_signal == "verify-failed" else "write-failed"
        return {"status": status, "changed": False}
    if not parts["changed"]:
        return idle

    result = unit.reload_or_restart("unbound.service", runner=lambda argv: _run(argv, 30))
    if result is None or result.returncode != 0:
        return {"status": "reload-failed", "changed": True}
    return {"status": "installed" if enabled else "removed", "changed": True}


def _rebind_active_smbd() -> str:
    service = "smbd.service"
    active = unit.systemctl("is-active", "--quiet", service, runner=lambda argv: _run(argv, 5))
    if active is None or active.returncode != 0:
        return "skipped"
    # Trixie's ExecReload sends SIGHUP, which reloads configuration but does
    # not open new listeners. try-restart also guards a concurrent Stop.
    restarted = unit.systemctl("try-restart", service, runner=lambda argv: _run(argv, 15))
    return "restart-failed" if restarted is None or restarted.returncode != 0 else "try-restart-ok"


def _up_receipt() -> dict[str, Any]:
    before, signal_name = _status()
    if before is None:
        return _receipt("up", False, signal_name, observed={"status": "unreadable"}, attempt="read-preflight")
    home, failure = _prepare_home("up", before)
    if failure is not None:
        return failure
    assert home is not None
    if before["connected"]:
        final = dict(before, preferences=home["desired"], homeRouteSignal=home["routeSignal"])
        final["loginUrl"] = None
        if home["changed"]:
            final["smbdRebind"] = _rebind_active_smbd()
        if not home["client"]:
            final["unboundTsNet"] = _sync_unbound_ts_net(True)
        changed = home["changed"] or final.get("unboundTsNet", {}).get("changed", False)
        return _receipt("up", True, observed=home["observed"], attempt="connected-home-preferences", final_receipt=final,
                        mutation=changed, changed=changed)
    up_flags = (["--reset"] if home["client"] else []) + home["upFlags"]
    result = _start_up(up_flags, before.get("loginUrl"))
    output = "" if result is None else result.stdout + "\n" + result.stderr
    match = LOGIN_URL.search(output)
    output_url = match.group(0) if match else None
    after, signal_name = _status()
    if after is None:
        return _receipt("up", False, signal_name, observed=home["observed"], could_change_to=["tailscaled login state", "tailscaled home preferences"],
                        attempt={"command": "tailscale up --timeout=12s", "preferenceFlags": up_flags, "returnCode": result.returncode if result else None},
                        final_receipt={"lastVerifiedPreferencesBeforeUp": home["desired"], "homeRouteSignal": home["routeSignal"]},
                        mutation=home["changed"] or result is not None, changed=True if home["changed"] else None)
    prefs, prefs_signal = _preferences(client=home["client"])
    if prefs is None or prefs != home["desired"]:
        return _receipt("up", False, prefs_signal if prefs is None else "tailscale-home-preferences-mismatch",
                        observed=home["observed"], attempt={"command": "tailscale up --timeout=12s", "preferenceFlags": up_flags,
                        "returnCode": result.returncode if result else None},
                        final_receipt=dict(after, preferences=prefs, homeRouteSignal=home["routeSignal"]),
                        mutation=home["changed"] or result is not None, changed=None)
    login_url = after.get("loginUrl")
    if output_url and login_url == before.get("loginUrl"):
        login_url = output_url
    login_url = login_url or output_url
    final = dict(after, preferences=prefs, homeRouteSignal=home["routeSignal"])
    final["loginUrl"] = None if after["connected"] else login_url
    pending = result is not None and after["status"] == "needs-login" and bool(login_url)
    ok = (result is not None and after["connected"]) or pending
    changed = home["changed"] or before["status"] != after["status"] or before["loginUrl"] != final["loginUrl"] or (result is not None and result.returncode == 0)
    if after["connected"]:
        final["smbdRebind"] = _rebind_active_smbd()
        if not home["client"]:
            final["unboundTsNet"] = _sync_unbound_ts_net(True)
            changed = changed or final["unboundTsNet"]["changed"]
    return _receipt("up", ok, "none" if ok else "tailscale-up-not-connected", observed=home["observed"],
                    could_change_to=["tailscaled login state"],
                    attempt={"command": "tailscale up --timeout=12s", "preferenceFlags": up_flags, "returnCode": result.returncode if result else None},
                    final_receipt=final, mutation=changed, changed=changed)


def _down_receipt() -> dict[str, Any]:
    before, signal_name = _status()
    if before is None:
        return _receipt("down", False, signal_name, observed={"status": "unreadable"}, attempt="read-preflight")
    result = _run([TAILSCALE, "down"], 15)
    after, signal_name = _status()
    if after is None:
        return _receipt("down", False, signal_name, observed=before, could_change_to=["tailscaled login state"],
                        attempt={"command": "tailscale down", "returnCode": result.returncode if result else None}, mutation=result is not None)
    ok = result is not None and result.returncode == 0 and after["connected"] is False
    changed = before["status"] != after["status"]
    if ok:
        try:
            client = _is_client_profile()
        except (OSError, ValueError, UnicodeError, RecursionError):
            after["unboundTsNet"] = {"status": "profile-unreadable", "changed": False}
        else:
            if not client:
                after["unboundTsNet"] = _sync_unbound_ts_net(False)
                changed = changed or after["unboundTsNet"]["changed"]
    return _receipt("down", ok, "none" if ok else "tailscale-down-readback-failed", observed=before,
                    could_change_to=["tailscaled login state"],
                    attempt={"command": "tailscale down", "returnCode": result.returncode if result else None},
                    final_receipt=after, mutation=changed, changed=changed)


def _authkey_receipt(key: str | None) -> dict[str, Any]:
    if not isinstance(key, str) or len(key) > 1024 or not KEY_PATTERN.fullmatch(key):
        return _receipt("authkey", False, "tailscale-authkey-pattern-refused",
                        observed={"keySupplied": key is not None}, attempt="validate-key")
    before, signal_name = _status(4)
    if before is None:
        return _receipt("authkey", False, signal_name, observed={"status": "unreadable"}, attempt="read-preflight")
    home, failure = _prepare_home("authkey", before)
    if failure is not None:
        return failure
    assert home is not None
    up_flags = home["upFlags"]
    result = _run([TAILSCALE, "up", "--auth-key=file:/dev/stdin", "--timeout=18s", "--force-reauth", "--reset", *up_flags], 20, stdin=key + "\n")
    key = None
    after, signal_name = _status(4)
    if after is None:
        return _receipt("authkey", False, signal_name, observed=home["observed"], could_change_to=["tailscaled login state", "tailscaled home preferences"],
                        attempt={"command": "tailscale up --auth-key=file:/dev/stdin --timeout=18s", "preferenceFlags": up_flags, "returnCode": result.returncode if result else None},
                        final_receipt={"lastVerifiedPreferencesBeforeUp": home["desired"], "homeRouteSignal": home["routeSignal"]},
                        mutation=home["changed"] or result is not None, changed=True if home["changed"] else None)
    prefs, prefs_signal = _preferences(client=home["client"])
    if prefs is None or prefs != home["desired"]:
        return _receipt("authkey", False, prefs_signal if prefs is None else "tailscale-home-preferences-mismatch",
                        observed=home["observed"], attempt={"command": "tailscale up --auth-key=file:/dev/stdin --timeout=18s",
                        "preferenceFlags": up_flags, "returnCode": result.returncode if result else None},
                        final_receipt=dict(after, preferences=prefs, homeRouteSignal=home["routeSignal"]),
                        mutation=home["changed"] or result is not None, changed=None)
    ok = result is not None and result.returncode == 0 and after["connected"] is True
    changed = home["changed"] or before["status"] != after["status"] or (result is not None and result.returncode == 0)
    final = dict(after, preferences=prefs, homeRouteSignal=home["routeSignal"])
    if ok:
        final["smbdRebind"] = _rebind_active_smbd()
        if not home["client"]:
            final["unboundTsNet"] = _sync_unbound_ts_net(True)
    return _receipt("authkey", ok, "none" if ok else "tailscale-authkey-authentication-failed", observed=home["observed"],
                    could_change_to=["tailscaled login state"],
                    attempt={"command": "tailscale up --auth-key=file:/dev/stdin --timeout=18s", "preferenceFlags": up_flags, "returnCode": result.returncode if result else None},
                    final_receipt=final, mutation=changed, changed=changed)
