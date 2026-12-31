"""Hestia nginx site rendering and TLS configuration."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Sequence

from agathodaimon._nidus import write as nidus_write
from agathodaimon._nidus.path import appliance_runtime_path

from agathodaimon.lib.house_ca._certificates import _split_sans
from agathodaimon.lib.house_ca._core import _path, _receipt, _reload_nginx, _root, _run


def _nginx_safe(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and not re.search(r'[\s;{}"\'\\]', value)


def _route_options(upstream: Any, tailnet_port: Any, locations: Any, *, primitive: bool = True) -> tuple[int | None, list[dict[str, Any]] | None]:
    if primitive and (not _nginx_safe(upstream) or not upstream.startswith(("http://", "https://"))):
        raise ValueError("agathodaimon-nginx-input-invalid")
    if not primitive and upstream is not None:
        raise ValueError("agathodaimon-nginx-input-invalid")
    if tailnet_port is not None:
        if type(tailnet_port) is int:
            pass
        elif isinstance(tailnet_port, str) and re.fullmatch(r"[0-9]+", tailnet_port):
            tailnet_port = int(tailnet_port)
        else:
            raise ValueError("agathodaimon-nginx-input-invalid")
        if not 1 <= tailnet_port <= 65535:
            raise ValueError("agathodaimon-nginx-input-invalid")
    if locations is not None:
        if not isinstance(locations, list):
            raise ValueError("agathodaimon-nginx-input-invalid")
        paths = {"/"}
        for loc in locations:
            if (not isinstance(loc, dict) or not _nginx_safe(loc.get("path"))
                    or not re.match(r"^(?:=|\^~)?/", loc["path"]) or not _nginx_safe(loc.get("upstream"))
                    or not loc["upstream"].startswith(("http://", "https://"))
                    or type(loc.get("strip_authorization", False)) is not bool
                    or loc["path"] in paths):
                raise ValueError("agathodaimon-nginx-input-invalid")
            paths.add(loc["path"])
    return tailnet_port, locations


def _tailnet_name() -> str:
    try:
        executable = shutil.which("tailscale")
        if not executable:
            raise ValueError()
        result = _run([executable, "status", "--json"], timeout=30)
        name = json.loads(result.stdout)["Self"]["DNSName"]
        if not isinstance(name, str):
            raise ValueError()
        name = name.rstrip(".")
        dns, ips = _split_sans([name])
        if not name or ips or dns != [name.lower()]:
            raise ValueError()
        return dns[0]
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise ValueError("agathodaimon-portal-tailnet-name-unavailable") from None


HESTIA_HTTP = r"""map $http_upgrade $connection_upgrade { default upgrade; '' close; }

map $http_origin $hestia_cors_origin {
    default "";
    ~^https://([a-z0-9-]+\.)?home\.arpa$ $http_origin;
    ~^https://[a-z0-9-]+\.[a-z0-9-]+\.ts\.net(:[0-9]+)?$ $http_origin;
}
"""
HESTIA_TLS = """ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:secp256r1;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
ssl_session_cache shared:HestiaSSL:10m;
ssl_session_timeout 10m;
"""
HESTIA_PROXY = """proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host $host;
proxy_hide_header X-Powered-By;
"""

_PQ_TLS_GROUPS = ("X25519MLKEM768", "SecP384r1MLKEM1024")
_CLASSICAL_TLS_GROUPS = ("X25519", "secp384r1", "secp256r1")
_TLS_CURVE_DIRECTIVE = re.compile(r"(?m)^[ \t]*ssl_ecdh_curve\s+([^\s;#]+)\s*;")


def _openssl_read(*args: str) -> str:
    try:
        return _run(["openssl", *args], timeout=2).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return ""


def _supported_tls_groups() -> list[str]:
    # OpenSSL 3.5 publishes this listing under -tls-groups.
    advertised = _openssl_read("list", "-groups") or _openssl_read("list", "-tls-groups")
    names = set(advertised.casefold().replace(":", " ").split())
    if "p-384" in names:
        names.add("secp384r1")
    if "p-256" in names or "prime256v1" in names:
        names.add("secp256r1")
    groups = [group for group in _PQ_TLS_GROUPS + _CLASSICAL_TLS_GROUPS if group.casefold() in names]
    return groups or list(_CLASSICAL_TLS_GROUPS)


def _render_hestia_tls(groups: Sequence[str] | None = None) -> str:
    selected = _supported_tls_groups() if groups is None else groups
    return _TLS_CURVE_DIRECTIVE.sub(lambda _: f"ssl_ecdh_curve {':'.join(selected)};", HESTIA_TLS, count=1)


def _policy_options(max_body_size: Any, read_timeout: Any) -> dict[str, Any]:
    if not isinstance(max_body_size, str) or not re.fullmatch(r"[0-9]+[kKmMgG]?", max_body_size):
        raise ValueError("agathodaimon-nginx-input-invalid")

    def decimal(value: Any, lower: int, upper: int) -> int:
        if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
            value = int(value)
        if type(value) is not int or not lower <= value <= upper:
            raise ValueError("agathodaimon-nginx-input-invalid")
        return value

    return {"max_body_size": max_body_size, "read_timeout": decimal(read_timeout, 1, 86400)}


def _nginx_location(path: str, upstream: str, proxy_include: Path, read_timeout: int, strip_authorization: bool = False, error_page: bool = False) -> str:
    strip = ' proxy_set_header Authorization "";' if strip_authorization else ''
    intercept = ' error_page 502 503 504 = @fallback; proxy_intercept_errors on;' if error_page else ''
    if path.startswith("^~"):
        path = "^~ " + path[2:]
    elif path.startswith("="):
        path = "= " + path[1:]
    return (f'location {path} {{ include "{proxy_include}"; proxy_buffering off; '
            f'proxy_read_timeout {read_timeout}s;{strip}{intercept} proxy_pass {upstream}; }}')


def _hestia_seat() -> dict[str, Any] | None:
    seat_id = "hestia.portal.v1"
    try:
        data = json.loads((appliance_runtime_path("seats") / (seat_id + ".json")).read_text())
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, ValueError) as error:
        raise ValueError("agathodaimon-hestia-seat-invalid") from error
    if not isinstance(data, dict) or data.get("schema") != seat_id:
        raise ValueError("agathodaimon-hestia-seat-foreign")
    return data


def _hestia_render(row: dict[str, Any], seat: dict[str, Any] | None,
                   files: dict[str, tuple[str, str]], snippets: Path,
                   certificate: str, key_path: str) -> str:
    """Compose one complete route from already-read inputs, with no effects."""
    if not _nginx_safe(certificate) or not _nginx_safe(key_path):
        raise ValueError("agathodaimon-nginx-input-invalid")
    default_server = row.get("default_server", False)
    if type(default_server) is not bool:
        raise ValueError("agathodaimon-nginx-input-invalid")
    templates = seat.get("templates", {}) if seat else {}
    template = row.get("template")
    if seat is None and template is not None:
        raise ValueError("agathodaimon-hestia-seat-absent")
    if seat is not None:
        template = template or seat.get("fields", {}).get("template", {}).get("default")
        spec = templates.get(template)
        if not isinstance(spec, dict):
            raise ValueError("agathodaimon-hestia-template-unknown:" + str(template))
    else:
        spec = {"primitive": True}
    primitive = bool(spec.get("primitive"))
    port, locations = _route_options(row.get("upstream"), row.get("tailnet_port"), row.get("locations"), primitive=primitive)
    policy = _policy_options(row.get("max_body_size", "1m"), row.get("read_timeout", 60))
    fqdn = row.get("fqdn")
    if not isinstance(fqdn, str):
        raise ValueError("agathodaimon-nginx-input-invalid")
    names, ips = _split_sans([fqdn, *row.get("aliases", [])])
    if ips or not names or names[0] != row.get("fqdn"):
        raise ValueError("agathodaimon-nginx-input-invalid")
    includes = []
    error_pages = []
    aliases = []
    headers_include = f'include "{snippets / "headers.conf"}";'
    exact_locations = {loc["path"][1:] for loc in locations or [] if loc["path"].startswith("=")}
    for note, definition in (seat.get("notes", {}) if seat else {}).items():
        field = definition.get("row_field", note.replace("-", "_"))
        value = row.get(field)
        if value is None or (definition.get("kind") != "error-page" and (value is False or value == [])):
            continue
        if definition.get("templates") and template not in definition["templates"]:
            raise ValueError("agathodaimon-hestia-note-refused:" + note)
        if definition.get("kind") == "include":
            key = definition.get("choices", {}).get(value) if definition.get("choices") else definition.get("file")
            if not key or key not in files:
                raise ValueError("agathodaimon-hestia-note-refused:" + note)
            includes.append(f'include "{files[key][0]}";')
        elif definition.get("kind") == "error-page":
            if not _nginx_safe(value) or not value.startswith("/"):
                raise ValueError("agathodaimon-nginx-input-invalid")
            error_pages.append('error_page 403 404 500 502 503 504 = @fallback; '
                               f'location @fallback {{ {headers_include} try_files {value} =503; '
                               'add_header Cache-Control "no-cache, no-store, must-revalidate" always; '
                               'add_header Pragma "no-cache" always; add_header Expires "0" always; }')
        elif definition.get("kind") == "location" and field != "locations":
            if not isinstance(value, list):
                raise ValueError("agathodaimon-nginx-input-invalid")
            for item in value:
                if not isinstance(item, dict):
                    raise ValueError("agathodaimon-nginx-input-invalid")
                path, file = item.get("path"), item.get("file")
                if not _nginx_safe(path) or not path.startswith("/") or not _nginx_safe(file) or not file.startswith("/"):
                    raise ValueError("agathodaimon-nginx-input-invalid")
                if path in exact_locations:
                    raise ValueError("agathodaimon-nginx-input-invalid")
                exact_locations.add(path)
                aliases.append(f'location = {path} {{ {headers_include} alias {file}; add_header Cache-Control no-store; }}')
    locations_text = [_nginx_location(loc["path"], loc["upstream"], snippets / "proxy.conf", policy["read_timeout"], loc.get("strip_authorization", False), bool(error_pages)) for loc in locations or []]
    if primitive:
        template_body = _nginx_location('/', row["upstream"], snippets / "proxy.conf", policy["read_timeout"])
    else:
        key = spec.get("file")
        if key not in files:
            raise ValueError("agathodaimon-hestia-file-absent:" + str(key))
        template_body = files[key][1]
        for required in spec.get("requires", []):
            if row.get(required) is None or row.get(required) == "":
                raise ValueError("agathodaimon-hestia-template-hole-unfilled:" + required)
        for hole in spec.get("holes", []):
            value = row.get(hole, policy.get(hole))
            if value is None or value == "":
                raise ValueError("agathodaimon-hestia-template-hole-unfilled:" + hole)
            text = str(value)
            if not _nginx_safe(text):
                raise ValueError("agathodaimon-nginx-input-invalid")
            if hole == "root" and not text.startswith("/"):
                raise ValueError("agathodaimon-nginx-input-invalid")
            if hole == "fpm" and not text.startswith("unix:/"):
                match = re.fullmatch(r'(?:[A-Za-z0-9_.-]+|\[[A-Fa-f0-9:.]+\]):([0-9]{1,5})', text)
                if not match or not 1 <= int(match.group(1)) <= 65535:
                    raise ValueError("agathodaimon-nginx-input-invalid")
            template_body = template_body.replace("{{" + hole + "}}", text)
        missing = re.search(r"\{\{([^{}]+)\}\}", template_body)
        if missing:
            raise ValueError("agathodaimon-hestia-template-hole-unfilled:" + missing.group(1))
        template_body = template_body.rstrip()
    rendered = ' '.join([*includes, *error_pages, *aliases, *locations_text, template_body])
    shared = f'include "{snippets / "tls.conf"}"; client_max_body_size {policy["max_body_size"]};'
    common = f'http2 on; ssl_certificate {certificate}; ssl_certificate_key {key_path}; {shared} {rendered}'
    default_flag = " default_server" if default_server is True else ""
    result = f"server {{ listen 443 ssl{default_flag}; server_name {' '.join(names)}; {common} }}\n"
    if port is not None:
        result += f"server {{ listen *:{port} ssl; {common} }}\n"
    return result


def _hestia_inputs(row: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, tuple[str, str]]]:
    seat = _hestia_seat()
    if seat is None:
        return None, {}
    default = seat.get("fields", {}).get("template", {}).get("default")
    selected = row.get("template") or default
    spec = seat.get("templates", {}).get(selected)
    if not isinstance(spec, dict):
        raise ValueError("agathodaimon-hestia-template-unknown:" + str(selected))
    keys = [spec["file"]] if "file" in spec else []
    for name, note in seat.get("notes", {}).items():
        value = row.get(note.get("row_field", name.replace("-", "_")))
        if value is not None and value is not False and value != [] and note.get("templates") and selected not in note["templates"]:
            raise ValueError("agathodaimon-hestia-note-refused:" + name)
        if note.get("kind") == "include" and value is not None and value is not False:
            chosen = note.get("choices", {}).get(value) if note.get("choices") else note.get("file")
            if chosen:
                keys.append(chosen)
    root = seat.get("files_root")
    if not isinstance(root, str) or not _nginx_safe(root) or not root.startswith("/"):
        raise ValueError("agathodaimon-nginx-input-invalid")
    files = {}
    for name in keys:
        if not _nginx_safe(name) or name.startswith("/") or ".." in Path(name).parts:
            raise ValueError("agathodaimon-nginx-input-invalid")
        path = _root() / root.lstrip("/") / name
        try:
            files[name] = (str(path), path.read_text())
        except OSError:
            raise ValueError("agathodaimon-hestia-file-absent:" + str(path)) from None
    return seat, files


def _hestia_row(prior: dict[str, Any], supplied: dict[str, Any], seat: dict[str, Any] | None) -> dict[str, Any]:
    """Carry the whole row and lower seat-declared note values into it."""
    row = dict(prior)
    notes = seat.get("notes", {}) if seat else {}
    if not seat and any(value is not None for value in supplied.values()):
        raise ValueError("agathodaimon-hestia-seat-absent")
    for name, value in supplied.items():
        if value is None:
            continue
        if name == "template":
            row[name] = value
            continue
        spec = notes.get(name)
        if not isinstance(spec, dict):
            continue
        if row.get("template") is None:
            row["template"] = seat.get("fields", {}).get("template", {}).get("default")
        field = spec.get("row_field", name.replace("-", "_"))
        if spec.get("kind") != "location":
            if seat.get("fields", {}).get(field, {}).get("type") == "boolean" and type(value) is not bool:
                raise ValueError("agathodaimon-nginx-input-invalid")
            row[field] = value
            continue
        values = value if isinstance(value, list) else [value]
        previous = list(row.get(field) or []) if field == "locations" else []
        for entry in values:
            if isinstance(entry, dict):
                previous.append(entry)
                continue
            if not isinstance(entry, str):
                raise ValueError("agathodaimon-nginx-input-invalid")
            at = entry.find("=", 1 if entry.startswith("=") else 0)
            if at < 1:
                raise ValueError("agathodaimon-nginx-input-invalid")
            left, right = entry[:at], entry[at + 1:]
            previous.append({"path": left, ("upstream" if field == "locations" else "file"): right})
        row[field] = previous
    return row


def apply_nginx(portal: str, upstream: str | None, certificate: str, key_path: str, aliases: Sequence[str] = (), *, tailnet_port: int | str | None = None, locations: list[dict[str, Any]] | None = None, max_body_size: Any = "1m", read_timeout: Any = 60, dry_run: bool = False, row: dict[str, Any] | None = None) -> dict[str, Any]:
    policy = _policy_options(max_body_size, read_timeout)
    if not portal:
        raise ValueError("agathodaimon-nginx-input-invalid")
    names, ips = _split_sans([portal, *aliases])
    if ips or not names or names[0] != portal:
        raise ValueError("agathodaimon-nginx-input-invalid")
    directory = _path("CADUCEUS_NGINX_DIR", "/etc/nginx/conf.d")
    snippets = _path("CADUCEUS_NGINX_SNIPPETS_DIR", "/etc/nginx/snippets/hestia")
    target = directory / f"agathodaimon-{portal.replace('.', '-')}.conf"
    legacy = directory / f"caduceus-{portal.replace('.', '-')}.conf"
    route_row = {**(row or {}), "fqdn": portal, "aliases": list(aliases), "upstream": upstream,
                 "tailnet_port": tailnet_port, "locations": locations, **policy}
    seat, files = _hestia_inputs(route_row)
    body = _hestia_render(route_row, seat, files, snippets, certificate, key_path)
    known_fields = set(seat.get("fields", {})) if seat else set()
    if seat:
        known_fields.update(note.get("row_field", name.replace("-", "_")) for name, note in seat.get("notes", {}).items())
    skipped_fields = sorted(set(route_row) - known_fields) if seat else []
    body_bytes = body.encode("utf-8")
    same = target.is_file() and target.read_bytes() == body_bytes
    legacy_present = legacy.is_file()
    if dry_run:
        return _receipt(
            "apply_nginx",
            changed=False,
            dry_run=True,
            portal=portal,
            aliases=names[1:],
            server_names=names,
            validated=False,
            reloaded=False,
            legacy_path=str(legacy),
            legacy_present=legacy_present,
            legacy_retired=False,
            legacy_remaining=legacy_present,
            replacement_written=False,
            plan=["stage-nginx", "validate-nginx", "activate-nginx"],
            commands=[["nginx", "-t"], ["systemctl", "reload-or-restart", "nginx"]],
            hestia_seat="present" if seat else "absent",
            skipped_fields=skipped_fields,
        )

    central = [(directory / "00-hestia-http.conf", HESTIA_HTTP.encode()),
               (snippets / "tls.conf", _render_hestia_tls().encode()),
               (snippets / "proxy.conf", HESTIA_PROXY.encode())]
    desired: list[tuple[Path, bytes | None]] = [*central, (target, body_bytes)]
    if legacy_present:
        desired.append((legacy, None))
    before = {path: path.read_bytes() if path.is_file() else None for path, _ in desired}
    directory.mkdir(parents=True, exist_ok=True)
    snippets.mkdir(parents=True, exist_ok=True)
    state: dict[str, Any] = {"validated": False, "rollback": False, "rollback_reloaded": False,
                             "validation_output": "", "reload_output": ""}

    def validate() -> None:
        try:
            result = _run(["nginx", "-t"], timeout=30)
            state["validation_output"] = (result.stdout + result.stderr).strip()
            state["validated"] = True
        except Exception:
            state["rollback"] = True
            raise

    def activate() -> None:
        rollback = state["rollback"] or not state["validated"]
        if rollback:
            # The shared writer calls reload even when a restore failed. Never
            # reload a mixture: first require every previous file byte back.
            if any((path.read_bytes() if path.is_file() else None) != old for path, old in before.items()):
                raise RuntimeError("agathodaimon-nginx-rollback-incomplete")
            if not state["validated"]:
                return
            _run(["nginx", "-t"], timeout=30)
        try:
            result = _reload_nginx()
            if rollback:
                state["rollback_reloaded"] = True
            else:
                state["reload_output"] = (result.stdout + result.stderr).strip()
        except Exception:
            state["rollback"] = True
            raise

    def readback() -> None:
        try:
            if any((path.read_bytes() if path.is_file() else None) != payload for path, payload in desired):
                raise RuntimeError("agathodaimon-nginx-readback-failed")
            # Nidus does not run verify/reload for an unchanged edit.
            if not state["validated"]:
                validate()
                activate()
        except Exception:
            state["rollback"] = True
            raise

    replacement_written = not same
    central_written = [str(path) for path, payload in central if before[path] != payload]
    try:
        nidus_write.write([{"path": path, "candidate": payload} for path, payload in desired],
                          verify=validate, reload=activate, readback=readback)
    except nidus_write.WriteError as error:
        steps = error.parts["attempt"]["steps"]
        failures = [f'{row["path"]}: {row.get("error_type", "error")}' for row in steps
                    if row.get("step") == "restore" and row.get("outcome") == "failed"]
        restored = not failures
        rollback_errors = [str(item) for item in error.restore_errors]
        restore_error = "; ".join([*failures, *rollback_errors]) or None
        failed_phase = error.parts["final_receipt"]["first_missing_signal"].removesuffix("-failed")
        stage = {"verify": "validate-nginx", "reload": "activate-nginx", "readback": "stage-nginx"}.get(failed_phase, "stage-nginx")
        cause = error.cause
        output = ((cause.stdout or "") + (cause.stderr or "")).strip() if isinstance(cause, subprocess.CalledProcessError) else str(cause)
        return _receipt(
            "apply_nginx", changed=not restored or (state["validated"] and not state["rollback_reloaded"]), ok=False, portal=portal,
            aliases=names[1:], server_names=names, validated=state["validated"],
            reloaded=False, restored=restored, restore_error=restore_error,
            rollback_reloaded=state["rollback_reloaded"],
            failed_step=stage, command_output=output,
            validation_output=state["validation_output"] if state["validated"] else output,
            first_missing_signal=f"agathodaimon-nginx-{stage}-{'timeout' if isinstance(cause, subprocess.TimeoutExpired) else 'failed'}",
            legacy_path=str(legacy), legacy_present=legacy_present,
            legacy_retired=legacy_present and not legacy.is_file(),
            legacy_remaining=legacy.is_file(), replacement_written=replacement_written,
            central_written=central_written,
            hestia_seat="present" if seat else "absent", skipped_fields=skipped_fields,
            proof="nginx-activation-refused",
        )
    legacy_remaining = legacy.is_file()
    return _receipt(
        "apply_nginx",
        changed=replacement_written or legacy_present or bool(central_written),
        portal=portal,
        aliases=names[1:],
        server_names=names,
        validated=True,
        reloaded=True,
        validation_output=state["validation_output"],
        reload_output=state["reload_output"],
        legacy_path=str(legacy),
        legacy_present=legacy_present,
        legacy_retired=legacy_present and not legacy_remaining,
        legacy_remaining=legacy_remaining,
        replacement_written=replacement_written,
        central_written=central_written,
        hestia_seat="present" if seat else "absent",
        skipped_fields=skipped_fields,
        proof="nginx-validated-and-reloaded",
    )
