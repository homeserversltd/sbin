"""Probe and configure the default Hermes profile's Matrix connection."""
from __future__ import annotations

from contextlib import closing
import grp
from http.client import HTTPConnection, HTTPException, HTTPSConnection
import json
import os
from pathlib import Path
import pwd
import re
import ssl
import stat
import subprocess
from typing import TypeGuard
from urllib.parse import urlsplit

from agathodaimon._envelope import wipe_bytes
from agathodaimon._nidus.lock import HOUSEHOLD_CONFIG_LOCK, held, held_dir
from agathodaimon.lib.identity_lock import identity_lock_path
from agathodaimon.lib.keyman_custody import store_key
from agathodaimon.lib.keyman_custody.secrets import (
    Refusal as SecretPutRefusal, config_snapshot, edit_register, existing_key, register_entries,
)
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.run import run
from agathodaimon._nidus.write import atomic_replace_at
from agathodaimon.hermes.model._common import _file_version, _hermes_home, _lstat, _restart_gateway
from agathodaimon.lib.keyman_export.index import KeymanExportError, export_credential

_DEFAULT_HOMESERVER = "https://matrix.home.arpa"
_SERVICE = "matrix_access_token"
_VENV = Path("opt/hermes/venv")
_ENV = ".env"
_ENV_LIMIT = 256 * 1024
_WHOAMI_LIMIT = 16 * 1024
_LOGIN_LIMIT = 16 * 1024
_DEVICE_DISPLAY_NAME = "HomeSI Hermes"
_TOKEN = b"MATRIX_ACCESS_TOKEN"
_HOME = b"MATRIX_HOMESERVER"
_USER = b"MATRIX_USER_ID"
_ALLOWED = b"MATRIX_ALLOWED_USERS"
_ALLOW_ALL = b"MATRIX_ALLOW_ALL_USERS"
_MATRIX_KEYS = {_TOKEN, _HOME, _USER, _ALLOWED, _ALLOW_ALL}
_TRUTHY = {b"true", b"1", b"yes", b"on"}
_AUTHORITY = re.compile(r"(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:.]+\])(?::[0-9]+)?")
_ASSIGNMENT = re.compile(
    rb"(?:\A(?:\xef\xbb\xbf)?|(?<=[\r\n]))[^\S\r\n]*(?:export[^\S\r\n]+)?"
    rb"(?:'([^']+)'|([^\s#=']+))[^\S\r\n]*=([^\S\r\n]*)"
)
_QUOTED = {
    ord('"'): re.compile(rb'"(?:[^"\\]|\\[\s\S])*"'),
    ord("'"): re.compile(rb"'(?:[^'\\]|\\[\s\S])*'"),
}
_QUOTED_TAIL = re.compile(rb"[^\S\r\n]*(?:#[^\r\n]*)?(?=[\r\n]|\Z)")
_UNQUOTED_COMMENT = re.compile(rb"\s+#")
_EOL = re.compile(rb"\r\n|[\r\n]")
_ESCAPES = {ord(c): n for c, n in zip("abfnrtv", b"\a\b\f\n\r\t\v")}
_EXEC_ERRORS = (OSError, KeyError, ValueError, subprocess.SubprocessError)


def root() -> Path:
    return appliance_runtime_path("config").parents[2]


def _text(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and all(c.isprintable() for c in value) and "${" not in value


def _user_id(value: object) -> TypeGuard[str]:
    return (isinstance(value, str) and _text(value)
            and re.fullmatch(r"@[^:\s]+:[^\s]+", value) is not None)


def _homeserver(value: object, *, loopback_http: bool) -> TypeGuard[str]:
    if (not isinstance(value, str) or not value.isascii() or not _text(value)
            or any(c.isspace() or c in "\"'\\?#" for c in value)):
        return False
    if not value.startswith(("https://", "http://")):
        return False
    try:
        url = urlsplit(value)
        if not _AUTHORITY.fullmatch(url.netloc) or url.path not in ("", "/") or url.port == 0:
            return False
        return url.scheme == "https" or (
            loopback_http and url.hostname in ("127.0.0.1", "localhost") and url.port is not None
        )
    except ValueError:
        return False


def _valid_bot_username(value: object) -> TypeGuard[str]:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= 255 and _text(value)


def _valid_token(value: bytearray) -> bool:
    # The gateway expands dotenv templates and trims surrounding whitespace.
    return (1 <= len(value) <= 511 and value.isascii() and not any(c in value for c in b'\0\r\n"')
            and value[0] not in b" \t\v\f" and value[-1] not in b" \t\v\f" and b"${" not in value)


def _contains_token(value: str, token: bytes | bytearray) -> bool:
    return bool(token and value.encode("utf-8").find(token) >= 0)


def _read_file(home: int, name: str) -> tuple[bytes, os.stat_result | None]:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=home)
    except FileNotFoundError:
        return b"", None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > _ENV_LIMIT:
            raise ValueError("invalid Hermes state file")
        raw = stream.read(_ENV_LIMIT + 1)
        if len(raw) > _ENV_LIMIT or _file_version(info) != _file_version(os.fstat(stream.fileno())):
            raise ValueError("Hermes state file changed during read")
    return raw, info


def _value_spans(raw: bytes | bytearray):
    """Find value spans, consuming multiline quoted bindings even for unrelated keys."""
    if b"\0" in raw or raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        raise ValueError("unsupported Hermes dotenv encoding")
    record_end = 0
    for match in _ASSIGNMENT.finditer(raw):
        if match.start() < record_end:
            continue
        start = match.end()
        quote = raw[start] if start < len(raw) else None
        if quote in _QUOTED:
            value = _QUOTED[quote].match(raw, start)
            if value is None or _QUOTED_TAIL.match(raw, value.end()) is None:
                continue  # python-dotenv ignores malformed quoted bindings.
            end = record_end = value.end()
        else:
            eol = _EOL.search(raw, start)
            record_end = eol.start() if eol else len(raw)
            if quote == ord("#") and match[3]:
                # KEY= # comment is empty; insert before its comment spacing.
                start = end = match.start(3)
            else:
                comment = _UNQUOTED_COMMENT.search(raw, start, record_end)
                end = comment.start() if comment else record_end
                while end > start and raw[end - 1] in b" \t\v\f":
                    end -= 1
        key = match[1] or match[2]
        if key in _MATRIX_KEYS:
            yield key, start, end


def _dotenv_value(value: bytes) -> bytes:
    if value[:1] == b"'":
        return re.sub(rb"\\([\\'])", lambda part: part[1], value[1:-1])
    if value[:1] == b'"':
        return re.sub(rb'''\\([\\'"abfnrtv])''',
                      lambda part: bytes((_ESCAPES.get(part[1][0], part[1][0]),)), value[1:-1])
    return value


def _env_facts(raw: bytes) -> dict:
    values = {key: _dotenv_value(raw[start:end]) for key, start, end in _value_spans(raw)}
    token = values.get(_TOKEN, b"").strip()

    def public(key):
        value = values.get(key, b"")
        try:
            text = value.decode("utf-8")
        except UnicodeDecodeError:
            text = value.decode("latin-1")
        if not _text(text) or (token and token in value):
            return ""
        return text

    homeserver = public(_HOME)
    return dict(homeserver=homeserver if _homeserver(homeserver, loopback_http=True) else "",
                user_id=public(_USER), allowed_users=public(_ALLOWED),
                allow_all_users=values.get(_ALLOW_ALL, b"").strip().lower() in _TRUTHY,
                env_token_present=bool(token))


def _gateway_state(raw: bytes) -> str:
    if not raw:
        return ""
    state = json.loads(raw)
    for field in ("platforms", "matrix", "state"):
        if not isinstance(state, dict):
            raise ValueError("invalid Hermes gateway state")
        if field not in state:
            return ""
        state = state[field]
    # Report only the gateway's state words, never error text or arbitrary data.
    return state if state in ("connecting", "connected", "retrying", "disconnected", "fatal", "disabled") else ""


def _runtime_run(target_root: Path, *args: str, timeout: int, install: bool = False):
    venv = target_root / _VENV
    command = [str(venv / "bin/python"), *args]
    env = {"HOME": str(target_root / "home/hermes"), "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
           "LANG": "C.UTF-8", "PIP_CONFIG_FILE": "/dev/null"}
    if target_root == Path("/"):
        uid = venv.stat().st_uid if install else pwd.getpwnam("hermes").pw_uid
        if uid != os.geteuid():
            if os.geteuid() != 0:
                raise PermissionError("Hermes runtime account required")
            account = pwd.getpwuid(uid)
            env["HOME"] = account.pw_dir
            command = ["/usr/sbin/runuser", "-u", account.pw_name, "--", *command]
    return run(command, env=env, stdin=subprocess.DEVNULL, timeout=timeout, kill_group=True,
               discard_stdout=True, discard_stderr=True)


def _mautrix_installed(target_root: Path) -> bool:
    try:
        return _runtime_run(target_root, "-I", "-B", "-c", "import mautrix", timeout=5).returncode == 0
    except _EXEC_ERRORS:
        return False


def _vault_token_present(target_root: Path) -> bool:
    try:
        return stat.S_ISREG((target_root / "vault/.keys" / f"{_SERVICE}.key").lstat().st_mode)
    except FileNotFoundError:
        return False


def empty_read_state() -> dict:
    return dict(homeserver="", user_id="", allowed_users="", allow_all_users=False,
                env_token_present=False, vault_token_present=False, mautrix_installed=False,
                gateway_connected=False, gateway_state="", connected=False)


def read_state(target_root: Path) -> dict:
    with _hermes_home(target_root, shared=True) as home:
        raw = _read_file(home, _ENV)[0] if home is not None else b""
        gateway_raw = _read_file(home, "gateway_state.json")[0] if home is not None else b""
        facts = _env_facts(raw)
        gateway = _gateway_state(gateway_raw)
    installed = _mautrix_installed(target_root)
    return dict(facts, vault_token_present=_vault_token_present(target_root), mautrix_installed=installed,
                gateway_state=gateway, gateway_connected=gateway == "connected",
                connected=bool(facts["env_token_present"] and facts["homeserver"] and installed
                               and gateway == "connected"))


def _login(homeserver: str, bot_username: str, bot_password: bytearray) -> tuple[bytearray, str]:
    if not _valid_bot_username(bot_username) or not bot_password:
        raise ValueError("Matrix login input invalid")
    url = urlsplit(homeserver)
    host = url.hostname
    if host is None:
        raise ValueError("Matrix homeserver has no host")
    kwargs = {"timeout": 10}
    if url.scheme == "https":
        connection = HTTPSConnection
        kwargs["context"] = ssl.create_default_context()
    else:
        connection = HTTPConnection
    body = bytearray()
    minted: bytearray | None = None
    try:
        password_text = bot_password.decode("utf-8")
        payload_json = json.dumps({
            "type": "m.login.password",
            "identifier": {"type": "m.id.user", "user": bot_username},
            "password": password_text,
            "initial_device_display_name": _DEVICE_DISPLAY_NAME,
        })
        del password_text
        body.extend(payload_json.encode("utf-8"))
        del payload_json
        # Direct connection only: no proxies or redirects may relay credentials.
        with closing(connection(host, url.port, **kwargs)) as client:
            try:
                client.request(
                    "POST",
                    "/_matrix/client/v3/login",
                    body=body,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
            finally:
                wipe_bytes(body)
            with client.getresponse() as response:
                if response.status != 200:
                    raise ValueError("Matrix login not accepted")
                raw = response.read(_LOGIN_LIMIT + 1)
        if len(raw) > _LOGIN_LIMIT:
            raise ValueError("Matrix login exceeded response budget")
        answer = json.loads(raw)
        del raw
        if not isinstance(answer, dict):
            raise ValueError("Matrix login did not return a JSON object")
        raw_token = answer.get("access_token")
        value = answer.get("user_id")
        del answer
        if not isinstance(raw_token, str):
            raise ValueError("Matrix login did not return an access token")
        minted = bytearray(raw_token, "utf-8")
        del raw_token
        if (not _valid_token(minted) or not _user_id(value)
                or _contains_token(value, minted) or _contains_token(value, bot_password)):
            raise ValueError("Matrix login response invalid")
        result = minted
        minted = None
        return result, value
    finally:
        wipe_bytes(body)
        if minted is not None:
            wipe_bytes(minted)


def _whoami(homeserver: str, token: bytearray) -> str:
    url = urlsplit(homeserver)
    host = url.hostname
    if host is None:
        raise ValueError("Matrix homeserver has no host")
    connection = HTTPSConnection if url.scheme == "https" else HTTPConnection
    # Direct connection only: no proxies or redirects may relay the bearer.
    with closing(connection(host, url.port, timeout=10)) as client:
        client.request("GET", "/_matrix/client/v3/account/whoami",
                       headers={"Authorization": b"Bearer " + token, "Accept": "application/json"})
        with client.getresponse() as response:
            if response.status != 200:
                raise ValueError("Matrix whoami not accepted")
            body = response.read(_WHOAMI_LIMIT + 1)
    if len(body) > _WHOAMI_LIMIT:
        raise ValueError("Matrix whoami exceeded response budget")
    answer = json.loads(body)
    value = answer.get("user_id") if isinstance(answer, dict) else None
    if not _user_id(value) or _contains_token(value, token):
        raise ValueError("Matrix whoami did not return a public user id")
    return value


def _register_token(path: Path, *, add: bool) -> None:
    with held_dir(HOUSEHOLD_CONFIG_LOCK, path=path.parent) as directory:
        raw, info = config_snapshot(directory, path.name)
        section, entries, matched = register_entries(raw, _SERVICE)
        if matched is not None:
            entry = entries[matched]
            if entry["name"] != _SERVICE or entry.get("builtin") is not False:
                raise ValueError("Matrix Keyman entry is not owner-managed")
        elif add:
            entries.append({"name": _SERVICE, "about": "Hermes Matrix access token", "builtin": False})
            updated = edit_register(raw, section, entries).encode("utf-8")
            if _file_version(info) != _file_version(_lstat(directory, path.name)):
                raise OSError("appliance config changed during Matrix token registration")
            atomic_replace_at(directory, path.name, updated, stat.S_IMODE(info.st_mode),
                              (info.st_uid, info.st_gid), fsync_dir=True)


def _store_token(token: bytearray, receipt: dict) -> bool:
    if os.geteuid() != 0 or os.environ.get("KEYMAN_ROOT") is not None:
        return False
    path = appliance_runtime_path("config")
    try:
        with held("keyman-secret-put", path=identity_lock_path().parent / "keyman-secret-put.lock"):
            _register_token(path, add=False)
            # A pre-seated Matrix key is allowed, but not a case alias or a link.
            existing_key(_SERVICE, owner=True)
            # Keep the original for the dotenv write; custody consumes its copy.
            outcome = store_key(_SERVICE, bytearray(token), username="secret", replace=True)
            receipt["mutation_performed"] |= outcome.mutation is True
            if not outcome.ok:
                return False
            receipt["token_stored_in_vault"] = True
            _register_token(path, add=True)
    except SecretPutRefusal:
        return False
    return True


def _append_quoted(out: bytearray, value: bytes | bytearray) -> None:
    out.append(ord('"'))
    for byte in value:
        if byte in b'\\"':
            out.append(ord("\\"))
        out.append(byte)
    out.append(ord('"'))


def _replace_env(target_root: Path, home: int, values: dict, receipt: dict) -> None:
    raw, info = _read_file(home, _ENV)
    out = bytearray()
    try:
        cursor = 0
        replaced = set()
        for key, start, end in _value_spans(raw):
            if key in values:
                out.extend(raw[cursor:start])
                _append_quoted(out, values[key])
                cursor = end
                replaced.add(key)
        out.extend(raw[cursor:])
        eol = _EOL.search(raw)
        newline = eol[0] if eol else b"\n"
        for key, value in values.items():
            if key not in replaced:
                if out and out[-1] not in b"\r\n":
                    out.extend(newline)
                out.extend(key + b"=")
                _append_quoted(out, value)
                out.extend(newline)

        owner = None
        if target_root == Path("/") and os.geteuid() == 0:
            owner = (pwd.getpwnam("hermes").pw_uid, grp.getgrnam("hermes").gr_gid)
        if _file_version(info) != _file_version(_lstat(home, _ENV)):
            raise OSError("Hermes dotenv changed during Matrix update")
        mode = 0o640
        if len(out) > _ENV_LIMIT:
            raise ValueError("Hermes dotenv exceeded size budget")
        updated = bytes(out)
        facts = _env_facts(updated)
        if (info is None or out != raw or stat.S_IMODE(info.st_mode) != mode
                or (owner is not None and owner != (info.st_uid, info.st_gid))):
            atomic_replace_at(home, _ENV, updated, mode, owner, prefix=".env.")
            receipt["mutation_performed"] = True
            os.fsync(home)
        receipt.update((key, facts[key]) for key in ("homeserver", "user_id", "allowed_users", "allow_all_users"))
    finally:
        wipe_bytes(out)


def connect_state(target_root: Path, payload: dict, access_token: bytearray | None, receipt: dict,
                  *, bot_password: bytearray | None = None) -> str:
    token = access_token
    minted_token: bytearray | None = None
    username = None
    stage = "input-invalid"
    try:
        bot_username = payload.get("bot_username")
        if bot_username is not None and not isinstance(bot_username, str):
            return "hermes-matrix-input-invalid"
        if isinstance(bot_username, str) and bot_username and not _valid_bot_username(bot_username):
            return "hermes-matrix-input-invalid"
        has_user = isinstance(bot_username, str) and bool(bot_username)
        has_pass = bot_password is not None and len(bot_password) > 0
        login_requested = not token and (has_user or has_pass)
        live = target_root == Path("/")
        homeserver = payload.get("homeserver")
        if homeserver is None:
            homeserver = _DEFAULT_HOMESERVER
        if not _homeserver(homeserver, loopback_http=bool(access_token) or (not live and login_requested)):
            return "hermes-matrix-homeserver-invalid"
        user_id, allowed_users, allow_all = (payload.get(k) for k in ("user_id", "allowed_users", "allow_all_users"))
        if ((user_id is not None and user_id != "" and not _user_id(user_id))
                or (allowed_users is not None and not _text(allowed_users))):
            return "hermes-matrix-input-invalid"
        flags = [payload.get(k) for k in ("verify_homeserver", "install_runtime", "restart_gateway")]
        if any(value is not None and type(value) is not bool for value in [*flags, allow_all]):
            return "hermes-matrix-input-invalid"
        verify, install, restart = (True if value is None else value for value in flags)
        if login_requested and has_user != has_pass:
            return "hermes-matrix-input-invalid"
        if login_requested and any(_contains_token(value, bot_password)
                                   for value in (homeserver, user_id, allowed_users) if value):
            return "hermes-matrix-input-invalid"
        if not token and not login_requested and not live:
            return "hermes-matrix-token-missing"
        stage = "env-write-failed"
        with _hermes_home(target_root, shared=False) as home:
            if home is None or (live and os.geteuid() != 0):
                return "hermes-matrix-env-write-failed"
            if not token:
                if login_requested:
                    stage = "login-failed"
                    receipt["homeserver"] = homeserver
                    try:
                        minted_token, login_user_id = _login(homeserver, bot_username, bot_password)
                    finally:
                        wipe_bytes(bot_password)
                    token = minted_token
                    user_id = user_id or login_user_id
                else:
                    try:
                        username, token = export_credential(_SERVICE)
                    except KeymanExportError:
                        return "hermes-matrix-token-missing"
            if (not _valid_token(token) or any(_contains_token(value, token)
                    for value in (homeserver, user_id, allowed_users) if value)):
                return "hermes-matrix-input-invalid"
            receipt["homeserver"] = homeserver
            if verify:
                stage = "whoami-failed"
                whoami = _whoami(homeserver, token)
                user_id = user_id or whoami
            if (access_token or minted_token) and live:
                stage = "vault-write-failed"
                if not _store_token(token, receipt):
                    return "hermes-matrix-vault-write-failed"
            installed = _mautrix_installed(target_root)
            if install and live and not installed:
                stage = "runtime-install-failed"
                if _runtime_run(target_root, "-m", "pip", "install", "--no-input", "mautrix",
                                timeout=180, install=True).returncode != 0:
                    return "hermes-matrix-runtime-install-failed"
                receipt["mutation_performed"] = True
                installed = _mautrix_installed(target_root)
                if not installed:
                    return "hermes-matrix-runtime-install-failed"
            receipt["mautrix_installed"] = installed
            stage = "env-write-failed"
            values = {_HOME: homeserver.encode("ascii"), _TOKEN: token}
            if user_id:
                values[_USER] = user_id.encode("utf-8")
            if allowed_users is not None:
                values[_ALLOWED] = allowed_users.encode("utf-8")
            if allow_all is not None:
                values[_ALLOW_ALL] = b"true" if allow_all else b"false"
            _replace_env(target_root, home, values, receipt)
            if restart and live:
                stage = "gateway-restart-failed"
                _restart_gateway()
                receipt.update(gateway_restarted=True, mutation_performed=True)
        return "none"
    except (*_EXEC_ERRORS, HTTPException, RecursionError):
        return "hermes-matrix-" + stage
    finally:
        for buffer in (username, token, minted_token, bot_password):
            if buffer is not None:
                wipe_bytes(buffer)
        if access_token is not None and access_token is not token:
            wipe_bytes(access_token)
