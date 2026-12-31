"""The household commit staff; Forgejo owns all review state."""
from __future__ import annotations

import contextlib
from dataclasses import replace
from functools import partial
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import select
import shlex
import shutil
import ssl
import stat
import subprocess
import sys
import threading
import time
import tomllib
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request as HTTPRequest, build_opener
import uuid

from agathodaimon import _envelope
from agathodaimon._envelope import (
    EnvelopeError, Request, appliance_runtime_path, attach, read,
)
from agathodaimon.lib.keyman_custody import REDACTED, _scrub, store_key
from agathodaimon._nidus.path import rooted_path as _rooted, runtime_root
from agathodaimon._nidus.receipt import emit, now_iso
from agathodaimon._nidus import run as nidus_run
from agathodaimon.lib.keyman_export.index import KeymanExportError, MISSING_KEY, export_credential
from agathodaimon._nidus.receipt_fields import nullable_signal, receipt_signal

FORGE = "git.home.arpa"
HOMESERVER_ENSURE_CARTRIDGE = "http://home.arpa:3014/api/v1/woodpecker/ensure-cartridge"
SERVICE = "forgejo_token"
VAULT_TOKEN = "/vault/.keys/" + SERVICE + ".key"
ROOT_TOKEN = "/etc/default/forgejo"
VERBS = ("propose", "admit", "forge-token", "forge", "new-tab")
WRITES = frozenset(("propose", "admit", "forge-token", "new-tab"))
MAX_INPUT = 65536
MAX_RESPONSE = 65536
GIT = "/usr/bin/git"
XENIA_SEED = "/usr/share/homeserver/xenia-seed/template"
_REQUEST_FIELDS = {
    "propose": ("repo", "message", "branch"),
    "admit": ("repo", "pr"),
    "forge": (),
    "forge-token": (),
    "new-tab": ("id", "into", "display"),
}

_DIAGNOSTICS = {
    "thyrsus-token-absent": ("token-missing", "Add your HomeServer's Forgejo token in Your Keys."),
    "thyrsus-vault-locked": ("vault-unavailable", "Unlock your appliance vault and try again."),
    "thyrsus-forge-refused": ("forge-reply-invalid", "Check the repository and your token permissions in Forgejo."),
    "new-tab-seed-invalid": ("seed-files-invalid", "Update the custom tab starter files and try again."),
    "new-tab-into-invalid": ("into-missing-or-not-dir", "Choose an existing folder for your custom tab."),
}
_INTO_HINTS = {
    "into-not-absolute": "Enter the full folder path, starting with /.",
    "into-missing-or-not-dir": "Choose an existing folder for your custom tab.",
    "into-uid-not-allowed": "Choose a folder owned by you or, on HomeSI, by your assistant.",
    "into-hermes-scope-forbidden": "Choose a project folder outside the assistant's private settings and your home folder.",
    "into-target-exists": "Choose a different tab ID or a folder without that tab already in it.",
}


class Refusal(Exception):
    def __init__(self, signal, **details):
        super().__init__(signal)
        self.signal = signal
        self.details = details
        if signal in _DIAGNOSTICS:
            detail, hint = _DIAGNOSTICS[signal]
            self.details.setdefault("detail", detail)
            self.details.setdefault("hint", hint)


def _into_refusal(detail):
    return Refusal("new-tab-into-invalid", detail=detail, hint=_INTO_HINTS[detail])


def _diagnostic(text, secrets=(), *, tail=False):
    # Scrub before flattening and clipping. Git can quote or URL-encode a credential.
    values = set()
    for secret in secrets:
        value = secret.decode("utf-8", "replace")
        if value:
            uri = quote(value, safe="")
            values.update((value, uri, re.sub(r"%[0-9A-F]{2}", lambda match: match[0].lower(), uri),
                           json.dumps(value)[1:-1]))
    text = _scrub(text, values)
    text = re.sub(r"(?i)(https?://)[^/\s]+@", r"\1[redacted]@", text)
    text = re.sub(r"(?im)\b(?:proxy-)?authorization[ \t]*:[^\r\n]*", "[redacted]", text)
    text = re.sub(r"(?i)\b(?:password|passwd|access_token|forgejo_token|woodpecker_token|token)[ \t]*=[^\s&]+",
                  "[redacted]", text)
    text = " ".join("".join(char if char.isprintable() else " " for char in text).split())
    text = _scrub(text, values)
    if tail:
        text = text.encode("utf-8")[-512:].decode("utf-8", "ignore")
    else:
        text = text[:256]
    return text if text and not any(value in text for value in values) else None


def _zero(value):
    if isinstance(value, bytearray):
        value[:] = b"\0" * len(value)


def _json_file(coordinate):
    try:
        with appliance_runtime_path(coordinate).open(encoding="utf-8") as stream:
            value = json.load(stream)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError, UnicodeError):
        return {}


def _configuration():
    block = _json_file("config").get("thyrsus")
    if not isinstance(block, dict) or block.get("enabled") is not True:
        raise Refusal("thyrsus-disabled")
    # This is a household coordinate, never a caller-selected credential destination.
    if block.get("forge", FORGE) != FORGE:
        raise Refusal("thyrsus-forge-invalid")
    from agathodaimon.carapace import normalize_profile
    profile = normalize_profile(_json_file("profile").get("profile"))
    if not isinstance(profile, str) or not profile:
        raise Refusal("thyrsus-profile-unsupported")
    return profile


def _vault():
    vault = _rooted("/vault")
    if not (vault / ".keys").is_dir():
        raise Refusal("thyrsus-vault-locked")
    if os.environ.get("AGATHODAIMON_SCRATCH_ROOT") is None and not os.path.ismount(vault):
        raise Refusal("thyrsus-vault-locked")
    return vault


def _env_field(path, key):
    try:
        descriptor = os.open(_rooted(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return b""
    with os.fdopen(descriptor, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("credential-not-regular")
        data = stream.read(8193)
    if len(data) > 8192:
        raise ValueError("credential-too-large")
    prefix = key.encode("ascii") + b"="
    for line in data.splitlines():
        if line.startswith(prefix):
            value = line[len(prefix):].strip()
            if len(value) >= 2 and value[:1] == value[-1:] and value[:1] in (b"'", b'"'):
                value = value[1:-1]
            return value
    return b""


def _token_file_eligible(path):
    try:
        metadata = _rooted(path).lstat()
        return stat.S_ISREG(metadata.st_mode) and metadata.st_size > 0
    except (OSError, ValueError, Refusal):
        return False


def _vault_token_eligible():
    return _token_file_eligible(VAULT_TOKEN)


def _credential_seat():
    if _vault_token_eligible():
        return VAULT_TOKEN
    if _token_file_eligible(ROOT_TOKEN):
        return ROOT_TOKEN
    return None


def _token_present(profile):
    seat = _credential_seat()
    if seat == VAULT_TOKEN:
        return True
    if seat is None:
        return False
    try:
        return bool(_env_field(seat, "FORGEJO_TOKEN"))
    except (OSError, ValueError, Refusal):
        return False


def _credential_bytes(profile, *, keyman_only=False):
    username = bytearray()
    password = bytearray()
    exported_username = exported_password = None
    try:
        seat = _credential_seat()
        if seat is None or (keyman_only and seat != VAULT_TOKEN):
            raise Refusal("thyrsus-token-absent")
        if seat == VAULT_TOKEN:
            if os.environ.get("AGATHODAIMON_SCRATCH_ROOT") is not None:
                raise Refusal("thyrsus-token-absent")
            try:
                exported_username, exported_password = export_credential(SERVICE)
                username.extend(exported_username)
                password.extend(exported_password)
            except KeymanExportError as error:
                signal_name = "thyrsus-token-absent" if error.signal == MISSING_KEY else "thyrsus-vault-locked"
                raise Refusal(signal_name) from None
        else:
            try:
                username.extend(_env_field(seat, "FORGEJO_USERNAME") or b"owner")
                password.extend(_env_field(seat, "FORGEJO_TOKEN"))
            except (OSError, ValueError, Refusal):
                raise Refusal("thyrsus-token-absent") from None
        if not password or len(password) > 4096 or any(x in password for x in (0, 10, 13)):
            raise Refusal("thyrsus-token-absent")
        try:
            owner = username.decode("ascii")
        except UnicodeError:
            raise Refusal("thyrsus-token-absent") from None
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", owner):
            raise Refusal("thyrsus-token-absent")
        yield owner, username, password
    finally:
        _zero(exported_username)
        _zero(exported_password)
        _zero(username)
        _zero(password)


_credential = contextlib.contextmanager(_credential_bytes)


def _connection():
    return http.client.HTTPSConnection(FORGE, timeout=5, context=ssl.create_default_context())


def _api(profile, method, path, payload=None, *, expected_owner=None, keyman_only=False):
    # Read the selected credential for each API call, only for the household forge.
    with _credential(profile, keyman_only=keyman_only) as (owner, username, password):
        if expected_owner is not None and owner != expected_owner:
            raise Refusal("thyrsus-token-absent")
        connection = _connection()
        auth = bytearray(b"token ")
        auth.extend(password)
        headers = {"Accept": "application/json", "Content-Type": "application/json", "Authorization": auth}
        response = None
        try:
            body = json.dumps(payload, separators=(",", ":")) if payload is not None else None
            connection.request(method, "/api/v1" + path(owner), body=body, headers=headers)
            response = connection.getresponse()
            status_code = response.status
            if not 200 <= status_code < 300:
                message = None
                try:
                    error_body = json.loads(response.read(4096))
                    if isinstance(error_body, dict) and isinstance(error_body.get("message"), str):
                        message = _diagnostic(error_body["message"], (password,))
                except (ValueError, RecursionError, OSError, http.client.HTTPException):
                    pass  # A missing error message cannot erase the known HTTP refusal.
                fields = {"forge_message": message} if message else {}
                hint = ("Check that your HomeServer's Forgejo token is current and allows this action."
                        if status_code in (401, 403) else _DIAGNOSTICS["thyrsus-forge-refused"][1])
                raise Refusal("thyrsus-forge-refused", http_status=status_code,
                              detail="forge-http-refused", hint=hint, **fields)
            content = response.read(MAX_RESPONSE + 1)
            if len(content) > MAX_RESPONSE:
                raise Refusal("thyrsus-forge-refused", http_status=status_code, detail="forge-reply-too-large")
            if not content:
                return {}, owner, status_code
            try:
                value = json.loads(content)
            except (ValueError, RecursionError):
                raise Refusal("thyrsus-forge-refused", http_status=status_code) from None
            if not isinstance(value, dict):
                raise Refusal("thyrsus-forge-refused", http_status=status_code)
            return value, owner, status_code
        except Refusal:
            raise
        except (OSError, http.client.HTTPException, UnicodeError):
            raise Refusal("thyrsus-forge-unreachable") from None
        finally:
            headers.clear()
            _zero(auth)
            if response is not None:
                response.close()
            connection.close()


def _reachable():
    connection = _connection()
    response = None
    try:
        connection.request("GET", "/api/v1/version", headers={"Accept": "application/json"})
        response = connection.getresponse()
        return True
    except (OSError, http.client.HTTPException):
        return False
    finally:
        if response is not None:
            response.close()
        connection.close()


def _allowed_accounts(profile: str) -> tuple[str, ...]:
    if profile in ("homesi", "test-homesi"):
        return ("owner", "hermes")
    return ("owner",)


def _check_account_scope(path: Path, account: pwd.struct_passwd, refusal_signal: str) -> None:
    if account.pw_name != "hermes":
        return
    resolved = path.resolve(strict=False)
    forbidden = [Path(account.pw_dir) / ".hermes"]
    try:
        forbidden.append(Path(pwd.getpwnam("owner").pw_dir))
    except KeyError:
        forbidden.append(Path("/home/owner"))
    for boundary in forbidden:
        boundary_resolved = boundary.resolve(strict=False)
        for target in (path, resolved):
            for limit in (boundary, boundary_resolved):
                if target == limit or target.is_relative_to(limit):
                    if refusal_signal == "new-tab-into-invalid":
                        raise _into_refusal("into-hermes-scope-forbidden")
                    raise Refusal(refusal_signal)


def _repo_account(path: Path, profile: str, refusal_signal: str) -> pwd.struct_passwd | None:
    if os.geteuid() != 0:
        return None
    try:
        uid = path.stat().st_uid
    except OSError:
        raise Refusal(refusal_signal) from None
    matched = None
    for name in _allowed_accounts(profile):
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            continue
        if entry.pw_uid == uid:
            matched = entry
            break
    if matched is None:
        if refusal_signal == "new-tab-into-invalid":
            raise _into_refusal("into-uid-not-allowed")
        raise Refusal(refusal_signal)
    _check_account_scope(path, matched, refusal_signal)
    return matched


def _git_environment(account: pwd.struct_passwd | None = None) -> dict[str, str]:
    environment = {key: os.environ[key] for key in (
        "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR",
    ) if key in os.environ}
    environment.update(GIT_TERMINAL_PROMPT="0")
    if account is not None:
        environment["HOME"] = account.pw_dir
    elif os.geteuid() == 0:
        raise Refusal("thyrsus-repo-not-a-worktree")
    return environment


def _git_identity(account: pwd.struct_passwd | None) -> dict[str, Any]:
    # A privileged crossing reads secrets, but Git and repository hooks stay custodian-plane.
    if os.geteuid() != 0:
        return {}
    if account is None:
        raise Refusal("thyrsus-repo-not-a-worktree")
    return {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": os.getgrouplist(account.pw_name, account.pw_gid)}


@contextlib.contextmanager
def _capture_stderr(*, http_status=False):
    # Drain continuously without retaining the complete child stream or writing it to disk.
    read_fd, write_fd = os.pipe()
    captured = SimpleNamespace(window=b"", clipped=False, http_status=None)
    stop = threading.Event()

    def drain():
        os.set_blocking(read_fd, False)
        poller = select.poll()
        poller.register(read_fd, select.POLLIN)
        while not stop.is_set():
            if not poller.poll(100):
                continue
            try:
                chunk = os.read(read_fd, 4096)
            except BlockingIOError:
                continue
            if not chunk:
                return
            window = captured.window + chunk
            captured.clipped |= len(window) > 32768
            captured.window = window[-32768:]
            if http_status:
                found = re.search(rb"returned error:\s*([1-5][0-9]{2})", window)
                if found:
                    captured.http_status = int(found[1])

    reader = threading.Thread(target=drain, daemon=True)
    try:
        reader.start()
        yield write_fd, captured
    finally:
        os.close(write_fd)
        if reader.ident is not None:
            reader.join(timeout=1)
            stop.set()  # A descendant may still hold the write end.
            reader.join()
        os.close(read_fd)


def _stderr_fields(captured, secrets=()):
    raw = captured.window
    if captured.clipped:
        raw = raw.partition(b"\n")[2]  # The first retained line may contain a clipped credential.
    tail = _diagnostic(raw.decode("utf-8", "replace"), secrets, tail=True)
    return {"stderr_tail": tail} if tail else {}


def _git(repo, arguments, *, account: pwd.struct_passwd | None = None,
         environment=None, inherited=(), capture=True, http_status=False, secrets=()):
    identity = _git_identity(account)
    env = environment if environment is not None else _git_environment(account)
    command = [GIT, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", "-C", str(repo), *arguments]
    captured = None
    try:
        with _capture_stderr(http_status=http_status) as (error_fd, captured):
            result = nidus_run.run(command, timeout=45, text=False, discard_stdout=not capture,
                                   stderr=error_fd, stdin=subprocess.DEVNULL, env=env,
                                   pass_fds=inherited, kill_group=True, **identity)
    except (OSError, subprocess.SubprocessError):
        diagnostics = _stderr_fields(captured, secrets) if captured is not None else {}
        raise Refusal("thyrsus-git-failed", **diagnostics) from None
    return SimpleNamespace(returncode=result.returncode, stdout=result.stdout or b"",
                           http_status=captured.http_status,
                           diagnostics=_stderr_fields(captured, secrets) if result.returncode else {})


def _git_failure(result):
    return Refusal("thyrsus-git-failed", git_status=result.returncode, **result.diagnostics)


def _worktree(value, profile: str) -> tuple[Path, pwd.struct_passwd | None]:
    try:
        candidate = Path(value).expanduser().resolve(strict=True)
        account = _repo_account(candidate, profile, "thyrsus-repo-not-a-worktree")
        result = _git(candidate, ["rev-parse", "--show-toplevel"], account=account)
        if result.returncode != 0:
            raise ValueError()
        root = Path(result.stdout.decode("utf-8").strip()).resolve(strict=True)
        if account is not None:
            if root.stat().st_uid != account.pw_uid:
                raise ValueError()
            _check_account_scope(root, account, "thyrsus-repo-not-a-worktree")
        result = _git(root, ["rev-parse", "--is-inside-work-tree"], account=account)
        if result.returncode != 0 or result.stdout.strip() != b"true":
            raise ValueError()
        return root, account
    except (TypeError, OSError, ValueError, UnicodeError, Refusal):
        raise Refusal("thyrsus-repo-not-a-worktree") from None


def _resolve_forge_repo(repo: Path, account: pwd.struct_passwd | None) -> tuple[str, str]:
    result = _git(repo, ["remote", "get-url", "origin"], account=account)
    if result.returncode == 2:
        raise Refusal("thyrsus-remote-missing")
    if result.returncode != 0:
        raise _git_failure(result)
    raw = result.stdout.removesuffix(b"\n")
    if not raw:
        raise Refusal("thyrsus-remote-missing")
    if raw == b"origin":
        # Git can print the remote name when its configured URL is empty.
        configured = _git(repo, ["config", "--null", "--get-all", "remote.origin.url"], account=account)
        if configured.returncode not in (0, 1):
            raise _git_failure(configured)
        if not configured.stdout.partition(b"\0")[0]:
            raise Refusal("thyrsus-remote-missing")
    try:
        url = raw.decode("ascii")
    except UnicodeError:
        raise Refusal("thyrsus-remote-invalid") from None
    for prefix in (f"https://{FORGE}/", f"ssh://git@{FORGE}/", f"git@{FORGE}:"):
        if url.startswith(prefix):
            parts = url.removeprefix(prefix).removesuffix("/").split("/")
            if len(parts) == 2:
                namespace, name = parts[0], parts[1].removesuffix(".git")
                if all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}", part) for part in (namespace, name)):
                    return namespace, name
            break
    raise Refusal("thyrsus-remote-invalid")


def _forge_repo_path(namespace, repo_name):
    return "/" + quote(namespace, safe="") + "/" + quote(repo_name, safe="")


def _push(repo, branch, profile, namespace, repo_name, *, account: pwd.struct_passwd | None = None,
          expected_owner=None, keyman_only=False, source_ref=None):
    if os.geteuid() == 0 and account is None:
        raise Refusal("thyrsus-repo-not-a-worktree")
    with _credential(profile, keyman_only=keyman_only) as (owner, username, password):
        if expected_owner is not None and owner != expected_owner:
            raise Refusal("thyrsus-token-absent")
        record = bytearray(b"username=")
        read_fd, write_fd = os.pipe()
        try:
            record.extend(username)
            record.extend(b"\npassword=")
            record.extend(password)
            record.extend(b"\n\n")
            os.set_blocking(write_fd, False)
            if os.write(write_fd, record) != len(record):
                raise Refusal("thyrsus-token-absent")
            os.close(write_fd)
            write_fd = -1
            helper = Path(__file__).with_name("_credential.py")
            command = "!" + shlex.join([sys.executable, "-B", str(helper)])
            environment = _git_environment(account)
            # No netrc or configured global helper can become a second credential source.
            environment.update(HOME="/nonexistent", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
            # Only a descriptor number crosses the environment, never credential bytes.
            environment["THYRSUS_CREDENTIAL_FD"] = str(read_fd)
            remote = "https://" + FORGE + _forge_repo_path(namespace, repo_name) + ".git"
            result = _git(repo, [
                "-c", "credential.helper=", "-c", "credential.helper=" + command,
                "-c", "credential.useHttpPath=true", "-c", "core.askPass=",
                "-c", "http.followRedirects=false", "-c", "http.sslVerify=true",
                "push", "--quiet", "--", remote, (source_ref or branch) + ":refs/heads/" + branch,
            ], account=account, environment=environment, inherited=(read_fd,), capture=False, http_status=True,
                secrets=(password,))
            if result.returncode != 0:
                if not _reachable():
                    raise Refusal("thyrsus-forge-unreachable", **result.diagnostics)
                if result.http_status is None:
                    raise _git_failure(result)
                raise Refusal("thyrsus-forge-refused", http_status=result.http_status, git_status=result.returncode,
                              detail="forge-push-refused", **result.diagnostics)
        finally:
            _zero(record)
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)


def _repo_api(namespace, repo_name):
    return "/repos" + _forge_repo_path(namespace, repo_name)


_SEED_DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_SEED_SIGNALS = frozenset(("new-tab-seed-unavailable", "new-tab-seed-invalid", "new-tab-into-invalid",
                           "thyrsus-git-failed"))


def _open_seed_directory(path):
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("seed-directory-not-absolute")
    fd = os.open("/", _SEED_DIRECTORY_FLAGS)
    try:
        for part in path.parts[1:]:
            child = os.open(part, _SEED_DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _copy_seed_directory(source, destination, depth=0):
    if depth > 32:
        raise Refusal("new-tab-seed-invalid", detail="seed-directory-too-deep")
    for name in os.listdir(source):
        if name.casefold() == ".git":
            raise Refusal("new-tab-seed-invalid", detail="seed-git-metadata-present")
        with contextlib.ExitStack() as stack:
            source_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=source)
            stack.callback(os.close, source_fd)
            info = os.fstat(source_fd)
            if stat.S_ISDIR(info.st_mode):
                os.mkdir(name, dir_fd=destination)
                target_fd = os.open(name, _SEED_DIRECTORY_FLAGS, dir_fd=destination)
                stack.callback(os.close, target_fd)
                _copy_seed_directory(source_fd, target_fd, depth + 1)
            elif stat.S_ISREG(info.st_mode):
                with os.fdopen(os.dup(source_fd), "rb") as incoming, os.fdopen(os.open(
                    name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o644 | (info.st_mode & 0o111), dir_fd=destination,
                ), "wb") as outgoing:
                    shutil.copyfileobj(incoming, outgoing)
            else:
                raise Refusal("new-tab-seed-invalid", detail="seed-file-type-invalid")


def _seed_text(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refusal("new-tab-seed-invalid")
        text = stream.read(2**22 + 1)
    if not text or len(text) > 2**22:
        raise Refusal("new-tab-seed-invalid")
    return text


def _seed_input(path, detail):
    try:
        return _seed_text(path)
    except (OSError, UnicodeError, Refusal):
        raise Refusal("new-tab-seed-invalid", detail=detail) from None


_GITIGNORE_HINT = "Update the custom tab starter files so .gitignore excludes /target/ and /.release/."


def _validate_seed_ignore():
    try:
        ignore = _seed_text(".gitignore")
    except FileNotFoundError:
        raise Refusal("new-tab-seed-invalid", detail="seed-gitignore-missing", hint=_GITIGNORE_HINT) from None
    except (OSError, UnicodeError, Refusal):
        raise Refusal("new-tab-seed-invalid", detail="seed-gitignore-incomplete", hint=_GITIGNORE_HINT) from None
    entries = {line.rstrip(" ") for line in ignore.split("\n")}
    for directory in ("target/", ".release/"):
        # Check the template itself, then ask Git so later negations cannot defeat it.
        if not {directory, "/" + directory} & entries or _git(
            Path("."), ["check-ignore", "--quiet", "--no-index", "--", directory], capture=False,
        ).returncode != 0:
            raise Refusal("new-tab-seed-invalid", detail="seed-gitignore-incomplete", hint=_GITIGNORE_HINT)


def _render_seed(tab_id, display, owner):
    _validate_seed_ignore()
    name = "cartridge-" + tab_id
    package_marker = "@@XENIA_PACKAGE_NAME@@"
    tab_marker = "@@XENIA_TAB_ID@@"
    outputs = {}
    for filename in ("Cargo.toml", "Cargo.lock"):
        detail = "seed-cargo-template-invalid" if filename == "Cargo.toml" else "seed-lock-template-invalid"
        template = _seed_input(filename + ".in", detail)
        if package_marker not in template or os.path.lexists(filename):
            raise Refusal("new-tab-seed-invalid", detail=detail)
        outputs[filename] = template.replace(package_marker, name)
    css = _seed_input("static/pack.css", "seed-pack-css-invalid")
    if tab_marker not in css:
        raise Refusal("new-tab-seed-invalid", detail="seed-pack-css-invalid")
    outputs["static/pack.css"] = css.replace(tab_marker, tab_id)
    try:
        manifest = json.loads(_seed_input("cartridge.json", "seed-cartridge-manifest-invalid"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("install"), dict):
            raise ValueError()
        manifest.update(id=tab_id, display=display, proxy_route="/api/tabs/" + tab_id)
        manifest["source"] = {"release_repo": owner + "/" + name, "ref": "main"}
        manifest["install"]["bin"] = "/var/lib/xenia/" + tab_id + "/" + name
    except (ValueError, RecursionError):
        raise Refusal("new-tab-seed-invalid", detail="seed-cartridge-manifest-invalid") from None
    outputs["cartridge.json"] = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"

    workflow = _seed_input(".woodpecker.yml", "seed-workflow-invalid")
    if any("@@XENIA_" in text for text in (*outputs.values(), workflow)):
        raise Refusal("new-tab-seed-invalid", detail="seed-unexpanded-placeholder")
    try:
        if tomllib.loads(outputs["Cargo.toml"])["package"]["name"] != name:
            raise ValueError()
    except (KeyError, TypeError, ValueError, RecursionError):
        raise Refusal("new-tab-seed-invalid", detail="seed-cargo-manifest-invalid") from None
    try:
        packages = tomllib.loads(outputs["Cargo.lock"])["package"]
        if not isinstance(packages, list):
            raise ValueError()
        roots = [p for p in packages if isinstance(p, dict) and p.get("name") == name and "source" not in p]
        if len(roots) != 1:
            raise ValueError()
    except (KeyError, ValueError, RecursionError):
        raise Refusal("new-tab-seed-invalid", detail="seed-lockfile-invalid") from None

    for path, text in outputs.items():
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        flags |= os.O_CREAT | os.O_EXCL if path in ("Cargo.toml", "Cargo.lock") else 0
        fd = os.open(path, flags, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise Refusal("new-tab-seed-invalid", detail="seed-output-ownership-invalid")
            stream.truncate(0)
            stream.write(text)
    for filename in ("Cargo.toml.in", "Cargo.lock.in"):
        os.unlink(filename)


def _seed_tab(seed, directory, tab_id, display, owner):
    # This runs only in the custodian process, including copy, Git, and cleanup.
    if os.geteuid() == 0:
        raise Refusal("new-tab-seed-invalid", detail="seed-custodian-required")
    try:
        source = _open_seed_directory(Path(seed))
    except (OSError, ValueError):
        raise Refusal("new-tab-seed-unavailable") from None
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, source)
        try:
            os.listdir(source)
        except OSError:
            raise Refusal("new-tab-seed-unavailable") from None
        try:
            parent = _open_seed_directory(Path(directory))
        except (OSError, ValueError):
            raise _into_refusal("into-missing-or-not-dir") from None
        stack.callback(os.close, parent)
        if os.fstat(parent).st_uid != os.geteuid():
            raise _into_refusal("into-uid-not-allowed")
        name = "cartridge-" + tab_id
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            raise _into_refusal("into-target-exists") from None
        made = None
        try:
            made = os.stat(name, dir_fd=parent, follow_symlinks=False)
            repo = os.open(name, _SEED_DIRECTORY_FLAGS, dir_fd=parent)
            stack.callback(os.close, repo)
            if not os.path.samestat(os.fstat(repo), made) or made.st_uid != os.geteuid():
                raise _into_refusal("into-uid-not-allowed")
            _copy_seed_directory(source, repo)
            os.fchdir(repo)
            local = Path(".")
            initial = _git(local, ["init", "--quiet", "-b", "main", "--template="], capture=False)
            if initial.returncode:
                raise _git_failure(initial)
            _render_seed(tab_id, display, owner)
            for args in (
                ["remote", "add", "origin", "https://" + FORGE + _forge_repo_path(owner, name) + ".git"],
                ["add", "--all", "--"],
                ["-c", "user.name=HomeServer", "-c", "user.email=owner@home.arpa", "commit", "--quiet", "-m", "New tab " + tab_id],
            ):
                result = _git(local, args, capture=False)
                if result.returncode:
                    raise _git_failure(result)
            head = _git(local, ["rev-parse", "--verify", "HEAD"])
            if head.returncode or not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", head.stdout.strip()):
                raise _git_failure(head)
            if not os.path.samestat(os.stat(name, dir_fd=parent, follow_symlinks=False), made):
                raise _into_refusal("into-target-exists")
            return head.stdout.decode("ascii").strip()
        except BaseException as error:
            refusal = error if isinstance(error, Refusal) else Refusal("new-tab-seed-invalid")
            # A replaced or unobservable directory is not ours to remove.
            try:
                os.fchdir(parent)
                if made is None or not os.path.samestat(os.stat(name, dir_fd=parent, follow_symlinks=False), made):
                    raise OSError("seed-directory-changed")
                shutil.rmtree(name, dir_fd=parent)
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    raise Refusal(refusal.signal, **refusal.details, rollback=True) from None
                raise OSError("seed-directory-still-present")
            except OSError:
                raise Refusal(refusal.signal, **refusal.details, rollback=False) from None


def _seed_child():
    try:
        print(_seed_tab(*json.load(sys.stdin)))
    except Refusal as error:
        fields = {name: error.details[name] for name in ("detail", "hint", "stderr_tail") if name in error.details}
        print(json.dumps({"signal": error.signal, **fields}))
        rollback = error.details.get("rollback")
        raise SystemExit(3 if rollback is True else 4 if rollback is False else 2) from None
    except (AttributeError, KeyError, OSError, OverflowError, RecursionError, TypeError, ValueError):
        print(json.dumps({"signal": "new-tab-seed-invalid"}))
        raise SystemExit(2) from None


def _prepare_tab(seed, directory, tab_id, display, owner, account):
    source_root = Path(__file__).resolve().parents[2]
    command = [sys.executable, "-IB", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
               "from agathodaimon.thyrsus._common import _seed_child; _seed_child()", str(source_root)]
    try:
        with _capture_stderr() as (error_fd, captured):
            result = nidus_run.run(command, input=json.dumps([str(seed), str(directory), tab_id, display, owner]),
                                   timeout=None, stderr=error_fd, env=_git_environment(account),
                                   **_git_identity(account))
    except OSError:
        raise Refusal("new-tab-seed-invalid", detail="seed-process-unavailable") from None
    except subprocess.SubprocessError:
        raise Refusal("new-tab-seed-invalid", detail="seed-process-failed", rollback=False) from None
    if result.returncode:
        diagnostics = _stderr_fields(captured)
        try:
            data = json.loads(result.stdout) if len(result.stdout) <= 4096 else None
        except (ValueError, RecursionError):
            data = None
        signal_name = data.get("signal") if isinstance(data, dict) else None
        if not isinstance(signal_name, str) or signal_name not in _SEED_SIGNALS or result.returncode not in (2, 3, 4):
            raise Refusal("new-tab-seed-invalid", detail="seed-reply-invalid", rollback=False, **diagnostics)
        detail = data.get("detail")
        if isinstance(detail, str) and re.fullmatch(r"(?:seed|into)-[a-z0-9-]{1,56}", detail):
            diagnostics["detail"] = detail
            if signal_name == "new-tab-into-invalid" and detail in _INTO_HINTS:
                diagnostics["hint"] = _INTO_HINTS[detail]
            elif detail in ("seed-gitignore-missing", "seed-gitignore-incomplete"):
                diagnostics["hint"] = _GITIGNORE_HINT
        tail = data.get("stderr_tail")
        if isinstance(tail, str) and (tail := _diagnostic(tail, tail=True)):
            diagnostics["stderr_tail"] = tail
        rollback = None if result.returncode == 2 else result.returncode == 3
        raise Refusal(signal_name, rollback=rollback, **diagnostics)
    head = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
        raise Refusal("thyrsus-git-failed", rollback=False, **_stderr_fields(captured))
    return head


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_ENSURE_SIGNALS = frozenset((
    "woodpecker-activation-unconfirmed", "woodpecker-api-invalid-reply",
    "woodpecker-api-refused", "woodpecker-api-unreachable", "woodpecker-arguments-invalid",
    "woodpecker-credential-invalid", "woodpecker-empty-repo-activation-refused",
    "woodpecker-forgejo-invalid-reply", "woodpecker-forgejo-refused", "woodpecker-forgejo-token-absent",
    "woodpecker-forgejo-unreachable", "woodpecker-ledger-unavailable", "woodpecker-operation-failed",
    "woodpecker-profile-unsupported", "woodpecker-push-hook-unconfirmed", "woodpecker-repo-mismatch",
    "woodpecker-request-invalid", "woodpecker-request-too-large", "woodpecker-token-absent",
    "woodpecker-vault-locked",
))


def _ci_failure(signal_name):
    return {"ok": False, "activated": False, "secret_seeded": False,
            "initial_build_triggered": False, "first_missing_signal": nullable_signal(signal_name)}


def _ensure_cartridge_on_homeserver(tab_id, forge_id, *, redeliver_push=False):
    invalid = _ci_failure("woodpecker-homeserver-invalid-reply")
    payload = {"id": tab_id, "forge_remote_id": forge_id}
    if redeliver_push:
        payload["redeliver_push"] = True
    request = HTTPRequest(HOMESERVER_ENSURE_CARTRIDGE, data=json.dumps(payload).encode("utf-8"),
                          headers={"Content-Type": "application/json"}, method="POST")
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    try:
        try:
            response = opener.open(request, timeout=20)
        except HTTPError as error:
            response = error
        with response:
            status = response.getcode()
            if 300 <= status < 400:
                return invalid
            body = response.read(MAX_RESPONSE + 1)
    except OSError:
        return _ci_failure("woodpecker-homeserver-unreachable")
    except http.client.HTTPException:
        return invalid
    try:
        data = json.loads(body) if len(body) <= MAX_RESPONSE else None
    except (ValueError, RecursionError):
        return invalid
    if not isinstance(data, dict) or type(data.get("ok")) is not bool:
        return invalid
    signal_name = receipt_signal(data)
    activated = data.get("activated") is True
    seeded = data.get("secret_seeded") is True
    triggered = activated and seeded and data.get("initial_build_triggered") is True
    ok = 200 <= status < 300 and data["ok"] and activated and seeded
    # Do not reflect arbitrary strings from a network reply into the receipt or its hints.
    if signal_name is None:
        if not ok:
            return invalid
    elif ok or not isinstance(signal_name, str) or signal_name not in _ENSURE_SIGNALS:
        return invalid
    return {"ok": ok, "activated": activated, "secret_seeded": seeded,
            "initial_build_triggered": triggered, "first_missing_signal": nullable_signal(signal_name)}


def _tab_next(receipt):
    edit = (f"Edit the scaffolded Rust tab at {receipt['path']}. Read CATALOG.md and the vendored "
            "xenia-kit builders; use them rather than writing raw card HTML or custom CSS.")
    propose = ("Submit changes with POST /api/v1/thyrsus/propose and show the customer the pr_url. "
               "Merge in Forgejo or use POST /api/v1/thyrsus/admit with the customer's approval "
               "or standing permission.")
    install = ("When the Release is ready, turn on Admin Mode on your HomeServer, press +, choose Add a tab, "
               f"paste {receipt['repo_url']} into Git repository link, and press Install tab.")
    reason = receipt["ci_reason"]
    if receipt["ci_activated"]:
        if receipt["initial_build_triggered"]:
            return [edit, propose, install]
        return [edit, propose,
                f"Woodpecker is already set up; the first build was not confirmed ({reason}). "
                "Merging those changes or pushing to main will trigger the first Release build.", install]
    if reason == "woodpecker-homeserver-unreachable":
        diagnosis = "Check that this device can reach your HomeServer at home.arpa:3014."
    elif reason in ("woodpecker-token-absent", "woodpecker-forgejo-token-absent", "woodpecker-vault-locked"):
        diagnosis = "Check the Woodpecker and Forgejo keys on your HomeServer and make sure its vault is unlocked."
    else:
        diagnosis = "Check your HomeServer's Woodpecker setup."
    return [f"Automatic Woodpecker setup did not complete ({reason}). {diagnosis}",
            "If needed, activate the repository at https://ci.home.arpa and add its FORGEJO_TOKEN secret there.",
            edit, propose + " Merging or pushing a change to main will start the first Release build.", install]


def _new_tab(payload, profile, receipt):
    from agathodaimon.woodpecker import _ci

    receipt.update(ci_activated=False, initial_build_triggered=False, ci_reason="woodpecker-not-attempted")
    tab_id = payload.get("id")
    if not isinstance(tab_id, str) or not _ci.SLUG.fullmatch(tab_id):
        raise Refusal("new-tab-id-invalid")
    into = payload.get("into")
    if not isinstance(into, str) or not os.path.isabs(into):
        raise _into_refusal("into-not-absolute")
    try:
        directory = Path(into).resolve(strict=True)
        info = directory.stat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError()
        account = _repo_account(directory, profile, "new-tab-into-invalid")
    except (OSError, ValueError, RuntimeError):
        raise _into_refusal("into-missing-or-not-dir") from None
    if account is None and info.st_uid != os.geteuid():
        raise _into_refusal("into-uid-not-allowed")
    repo = directory / ("cartridge-" + tab_id)
    if os.path.lexists(repo):
        raise _into_refusal("into-target-exists")
    display = payload.get("display")
    if display is None:
        display = tab_id.replace("-", " ").title()
    if not isinstance(display, str) or not display.strip() or "\0" in display:
        raise Refusal("thyrsus-arguments-invalid")
    try:
        seed = _rooted(XENIA_SEED)
        if not stat.S_ISDIR(seed.lstat().st_mode):
            raise OSError()
    except (OSError, ValueError):
        raise Refusal("new-tab-seed-unavailable") from None

    # Production new-tab requires the vault. The existing relocated Forgejo
    # credential seat remains usable with synthetic credentials in scratch only.
    keyman_only = runtime_root() == Path("/")
    with _credential(profile, keyman_only=keyman_only) as (owner, _, _token):
        pass
    api_auth = {"expected_owner": owner, "keyman_only": keyman_only}
    if not _reachable():
        raise Refusal("thyrsus-forge-unreachable")
    try:
        _api(profile, "GET", lambda _: _repo_api(owner, repo.name), **api_auth)
    except Refusal as error:
        if error.signal != "thyrsus-forge-refused" or error.details.get("http_status") != 404:
            raise
    else:
        raise Refusal("new-tab-repo-exists")

    try:
        head = _prepare_tab(seed, directory, tab_id, display, owner, account)
    except Refusal as error:
        rollback = error.details.get("rollback")
        if rollback is True:
            receipt["attempt"].append({"step": "seed", "ok": False})
        elif rollback is False:
            receipt["mutation_performed"] = None
            receipt["path"] = str(repo)
            receipt["attempt"].append({"step": "seed", "ok": None})
        diagnostics = {key: value for key, value in error.details.items() if key != "rollback"}
        raise Refusal(error.signal, **diagnostics) from None
    receipt["path"] = str(repo)
    receipt["mutation_performed"] = True
    receipt["attempt"].extend({"step": step, "ok": True} for step in ("seed", "origin", "stage", "commit"))
    receipt["attempt"].append({"step": "create-repository", "ok": None})
    created, _, status_code = _api(profile, "POST", lambda _: "/user/repos", {
        "name": repo.name, "private": True, "default_branch": "main", "auto_init": False,
    }, **api_auth)
    forge_id = created.get("id")
    if type(forge_id) is not int or not 0 < forge_id < 2**63 or created.get("full_name") != owner + "/" + repo.name:
        raise Refusal("thyrsus-forge-refused", http_status=status_code)
    receipt["attempt"][-1]["ok"] = True
    receipt["repo_url"] = "https://" + FORGE + _forge_repo_path(owner, repo.name)
    ensure_ci = None
    if profile in _ci.HOME_SERVER:
        ensure_ci = partial(_ci.ensure_cartridge_for_tab, profile=profile, expected_owner=owner)
    elif profile in _ci.HOME_SI:
        ensure_ci = _ensure_cartridge_on_homeserver

    retry_ci = False
    if ensure_ci is not None:
        ci = ensure_ci(tab_id, forge_id)
        retry_ci = ci["first_missing_signal"] == "woodpecker-empty-repo-activation-refused"
        receipt["ci_activated"] = ci["activated"] and ci["secret_seeded"]
        receipt["ci_reason"] = "woodpecker-ready-before-push" if ci["ok"] else ci["first_missing_signal"]
    else:
        receipt["ci_reason"] = "woodpecker-homeserver-only"

    _push(repo, "main", profile, owner, repo.name, account=account, source_ref=head, **api_auth)
    receipt["attempt"].append({"step": "push", "ok": True})
    if retry_ci:
        ci = ensure_ci(tab_id, forge_id, redeliver_push=True)
        receipt["ci_activated"] = ci["activated"] and ci["secret_seeded"]
        receipt["initial_build_triggered"] = receipt["ci_activated"] and ci["initial_build_triggered"]
        reason = ci["first_missing_signal"]
        if receipt["initial_build_triggered"]:
            reason = "woodpecker-push-webhook-queued"
        elif reason is None:
            reason = "woodpecker-push-webhook-unconfirmed"  # An older HomeServer did not report delivery.
        receipt["ci_reason"] = reason
    elif receipt["ci_activated"]:
        receipt.update(initial_build_triggered=True, ci_reason="woodpecker-ready-before-push")
    receipt["next"] = _tab_next(receipt)


def _propose(payload, profile, receipt):
    repo, account = _worktree(payload.get("repo"), profile)
    message = payload.get("message")
    if not isinstance(message, str) or not message.strip() or "\0" in message:
        raise Refusal("thyrsus-message-invalid")
    branch = payload.get("branch")
    if branch is None:
        from datetime import datetime, timezone
        branch = "thyrsus/" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if not isinstance(branch, str) or branch.startswith("-"):
        raise Refusal("thyrsus-branch-invalid")
    if _git(repo, ["check-ref-format", "--branch", branch], account=account).returncode != 0:
        raise Refusal("thyrsus-branch-invalid")
    if _git(repo, ["show-ref", "--verify", "--quiet", "refs/heads/" + branch], account=account).returncode == 0:
        raise Refusal("thyrsus-branch-exists")
    original_branch = _git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"], account=account)
    original_head = _git(repo, ["rev-parse", "--verify", "HEAD"], account=account)
    if original_branch.returncode not in {0, 1}:
        raise _git_failure(original_branch)
    if original_branch.returncode and original_head.returncode:
        raise _git_failure(original_head)
    if original_branch.returncode == 0:
        restore = ["switch", "--quiet", original_branch.stdout.decode("utf-8").strip()]
        if original_head.returncode != 0:
            restore = ["symbolic-ref", "HEAD", "refs/heads/" + original_branch.stdout.decode("utf-8").strip()]
    else:
        restore = ["switch", "--quiet", "--detach", original_head.stdout.decode("ascii").strip()]

    namespace, repo_name = _resolve_forge_repo(repo, account)
    repo_api = _repo_api(namespace, repo_name)
    if not _reachable():
        raise Refusal("thyrsus-forge-unreachable")
    metadata, _, _ = _api(profile, "GET", lambda _: repo_api)
    if metadata.get("empty") is True:
        raise Refusal("thyrsus-repo-empty")
    base = metadata.get("default_branch")
    if not isinstance(base, str) or not base:
        raise Refusal("thyrsus-base-branch-missing")
    try:
        _api(profile, "GET", lambda _: repo_api + "/branches/" + quote(base, safe=""))
    except Refusal as error:
        if error.signal == "thyrsus-forge-refused" and error.details.get("http_status") == 404:
            raise Refusal("thyrsus-base-branch-missing", http_status=404) from None
        raise

    author_config = []
    for field, default in (("user.name", "HomeServer"), ("user.email", "owner@home.arpa")):
        configured = _git(repo, ["config", "--get", field], account=account)
        if configured.returncode not in (0, 1):
            raise _git_failure(configured)
        if configured.returncode == 1 or not configured.stdout.strip():
            author_config.extend(("-c", field + "=" + default))

    receipt["branch"] = branch
    receipt["observed"] = {"worktree": True}
    for step, command in (("branch", ["switch", "--quiet", "-c", branch]),
                          ("stage", ["add", "--all", "--"])):
        result = _git(repo, command, account=account, capture=False)
        if result.returncode != 0:
            raise _git_failure(result)
        receipt["mutation_performed"] = True
        receipt["attempt"].append({"step": step, "ok": True})
    difference = _git(repo, ["diff", "--cached", "--quiet", "--exit-code"], account=account)
    if difference.returncode == 0:
        restored = _git(repo, restore, account=account, capture=False)
        if restored.returncode != 0:
            raise _git_failure(restored)
        receipt["attempt"].append({"step": "restore-original", "ok": True})
        if original_head.returncode == 0:
            deleted = _git(repo, ["branch", "--delete", "--", branch], account=account, capture=False)
            if deleted.returncode != 0:
                raise _git_failure(deleted)
            receipt["attempt"].append({"step": "delete-empty-branch", "ok": True})
        receipt["mutation_performed"] = False
        raise Refusal("thyrsus-nothing-to-propose")
    if difference.returncode != 1:
        raise _git_failure(difference)
    receipt["mutation_performed"] = True
    committed = _git(repo, [*author_config, "commit", "--quiet", "-m", message], account=account, capture=False)
    if committed.returncode != 0:
        raise _git_failure(committed)
    receipt["attempt"].append({"step": "commit", "ok": True})
    # Local commits remain visible on failure. No remote rollback is invented.
    _push(repo, branch, profile, namespace, repo_name, account=account)
    receipt["attempt"].append({"step": "push", "ok": True})
    pull, _, status_code = _api(profile, "POST", lambda _: repo_api + "/pulls", {
        "head": branch, "base": base, "title": message.splitlines()[0], "body": message,
    })
    number = pull.get("number")
    if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
        raise Refusal("thyrsus-forge-refused", http_status=status_code)
    confirmed, _, status_code = _api(profile, "GET", lambda _: repo_api + "/pulls/" + str(number))
    head = confirmed.get("head")
    if confirmed.get("state") != "open" or not isinstance(head, dict) or head.get("ref") != branch:
        raise Refusal("thyrsus-pr-unobserved", http_status=status_code)
    receipt["pr_url"] = "https://" + FORGE + _forge_repo_path(namespace, repo_name) + "/pulls/" + str(number)
    receipt["attempt"].append({"step": "pull-request", "ok": True})


def _admit(payload, profile, receipt):
    repo, account = _worktree(payload.get("repo"), profile)
    number = payload.get("pr")
    if isinstance(number, bool) or not re.fullmatch(r"[1-9][0-9]*", str(number)):
        raise Refusal("thyrsus-pr-invalid")
    namespace, repo_name = _resolve_forge_repo(repo, account)
    if not _reachable():
        raise Refusal("thyrsus-forge-unreachable")
    path = _repo_api(namespace, repo_name) + "/pulls/" + str(number)
    receipt["observed"] = {"worktree": True}
    receipt["mutation_performed"] = None
    _api(profile, "POST", lambda _: path + "/merge", {"Do": "merge"})
    receipt["mutation_performed"] = True
    receipt["attempt"].append({"step": "merge", "ok": True})
    pull, _, status_code = _api(profile, "GET", lambda _: path)
    merged_sha = pull.get("merge_commit_sha")
    if pull.get("merged") is not True or not isinstance(merged_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", merged_sha):
        raise Refusal("thyrsus-merge-unobserved", http_status=status_code)
    receipt["merged_sha"] = merged_sha
    receipt["attempt"].append({"step": "merged-readback", "ok": True})


def _set_token(token: bytearray | None, profile, receipt):
    hint = "Paste a Forgejo token of 1–511 UTF-8 bytes without spaces, quotes, or control characters."
    if not token:
        raise Refusal("thyrsus-token-absent", detail="token-empty")
    if len(token) > 511:
        raise Refusal("thyrsus-token-invalid", detail="token-too-long", hint=hint)
    try:
        text = token.decode("utf-8")
    except UnicodeError:
        raise Refusal("thyrsus-token-invalid", detail="token-not-utf8", hint=hint) from None
    if '"' in text:
        raise Refusal("thyrsus-token-invalid", detail="token-contains-quote", hint=hint)
    if any(char.isspace() for char in text):
        raise Refusal("thyrsus-token-invalid", detail="token-contains-whitespace", hint=hint)
    if not text.isprintable():
        raise Refusal("thyrsus-token-invalid", detail="token-not-printable", hint=hint)
    _vault()
    if os.environ.get("AGATHODAIMON_SCRATCH_ROOT") is not None:
        raise Refusal("thyrsus-token-absent", detail="token-storage-unavailable")
    outcome = store_key(SERVICE, token, username="owner", replace=True)
    receipt["mutation_performed"] = outcome.mutation
    if not outcome.ok:
        if outcome.signal.endswith(("non-root", "root-required", "uninitialized-system")):
            raise Refusal("thyrsus-vault-locked")
        raise Refusal("thyrsus-token-absent")
    receipt["attempt"].append({"step": "store-credential", "ok": True})


def _primitive_request(verb, payload, original=None, *, for_refusal=False):
    value = dict(original or {})
    defaults = {
        "schema": _envelope.SCHEMA,
        "intent_id": "thyrsus-" + uuid.uuid4().hex,
        "transition": "thyrsus/" + verb,
        "version": "1.0.0",
        "timestamp": now_iso(),
    }
    kernel = _envelope._envelope_kernel()
    if not kernel:
        # No requirements in primitive mode, but keep the legacy reply metadata.
        for key, default in defaults.items():
            value.setdefault(key, default)
    complete = True
    for key in kernel:
        if key in value:
            continue
        if key not in defaults:
            if not for_refusal:
                raise Refusal(f"thyrsus-kernel-field-unknown:{key}")
            complete = False
            continue
        value[key] = defaults[key]
    value["payload"] = payload
    return Request(value, complete, payload, json.dumps(value), value.get("intent_id"),
                   value.get("transition"), value.get("version"), value.get("timestamp"))


def _token_echo(request, token):
    # Keep the old redaction of any value repeated in caller-owned metadata.
    # The placeholder is reply metadata only; the action sees only the bytearray.
    secrets = {token.decode("utf-8")} if token else set()
    value = _scrub(request.value, secrets)
    if token is not None and isinstance(value.get("payload"), dict):
        value["payload"]["token"] = REDACTED
    return replace(request, value=value, raw_envelope=json.dumps(value),
                   transition=value.get("transition"), secret_bytes={},
                   load_context=_scrub(request.load_context, secrets))


def _reply(receipt, request, flat_token):
    if request is None:
        return receipt
    reply = attach(receipt, request)
    if request.envelope and request.secret_fields and flat_token:
        # Keep the existing placeholder for the legacy flat sender.
        reply["envelope"] = {"token": REDACTED, **reply["envelope"]}
    return reply


def _deed(verb, receipt, started):
    # Only fixed metadata, never repository, message, or request body.
    from agathodaimon._deed import send
    send("sbin", "thyrsus-" + verb, receipt["ok"], target="household-forge",
         duration_ms=int((time.monotonic() - started) * 1000))


def main_for(verb, arguments=None):
    started = time.monotonic()
    request = None
    token = None
    flat_token = False
    receipt = {"ok": False, "first_missing_signal": None,
               "mutation_performed": False, "observed": None, "could-change": [], "attempt": []}
    if verb == "propose":
        receipt.update(branch=None, pr_url=None)
    if verb == "admit":
        receipt.update(merged_sha=None)
    if verb == "forge":
        receipt.update(forge=FORGE, token_present=False, reachable=False)
    if verb == "new-tab":
        receipt.update(repo_url=None, path=None, next=[], ci_activated=False,
                       initial_build_triggered=False, ci_reason="woodpecker-not-attempted")
    try:
        # Only carry a complete fallback. The input may supply names we cannot default.
        fallback = _primitive_request(verb, {}, for_refusal=True)
        if fallback.envelope:
            request = fallback
        profile = _configuration()
        arguments = list(arguments or [])
        if arguments:
            raise Refusal("thyrsus-token-stdin-required" if verb == "forge-token"
                          else "thyrsus-arguments-invalid")
        else:
            try:
                incoming = read(known_fields=_REQUEST_FIELDS[verb],
                                secret_bytes=("token",) if verb == "forge-token" else (),
                                max_input_bytes=MAX_INPUT, quiet_on_tty=verb != "forge-token")
            except EnvelopeError as error:
                message = str(error)
                if message == "agathodaimon-envelope-input-too-large":
                    raise Refusal("thyrsus-request-too-large") from None
                if verb == "forge-token" and message == _envelope.SECRET_FIELD_INVALID:
                    # A non-string token is not accepted as an ordinary field.
                    receipt["could-change"] = ["store-credential"]
                    _set_token(None, profile, receipt)
                prefix = "missing envelope kernel keys: "
                if message.startswith(prefix):
                    for key in message[len(prefix):].split(","):
                        if key not in fallback.value:
                            raise Refusal(f"thyrsus-kernel-field-unknown:{key}") from None
                raise
            token = incoming.secret_bytes.get("token")
            payload = incoming.payload
            if incoming.envelope:
                request = incoming
            else:
                nested = incoming.value.get("payload")
                if isinstance(nested, dict):
                    if verb == "forge-token" and token is not None:
                        # A legacy wrapped flat object did not use a top-level token.
                        receipt["could-change"] = ["store-credential"]
                        _set_token(None, profile, receipt)
                    if verb != "forge-token":
                        payload = {name: nested[name] for name in incoming.known_fields if name in nested}
                request = replace(_primitive_request(verb, payload, incoming.value),
                                  known_fields=incoming.known_fields, secret_fields=incoming.secret_fields,
                                  gate_pin_present=incoming.gate_pin_present)
            if verb == "forge-token":
                request = _token_echo(request, token)
                flat_token = not incoming.envelope and token is not None
        if verb == "forge":
            receipt.update(token_present=_token_present(profile), reachable=_reachable())
            receipt["observed"] = {key: receipt[key] for key in ("forge", "token_present", "reachable")}
        elif verb == "propose":
            receipt["could-change"] = ["branch", "stage", "commit", "push", "pull-request"]
            _propose(payload, profile, receipt)
        elif verb == "admit":
            receipt["could-change"] = ["merge"]
            _admit(payload, profile, receipt)
        elif verb == "new-tab":
            receipt["could-change"] = ["seed", "commit", "create-repository", "push"]
            _new_tab(payload, profile, receipt)
        else:
            receipt["could-change"] = ["store-credential"]
            _set_token(token, profile, receipt)
        receipt["ok"] = True
    except Refusal as error:
        receipt.update(first_missing_signal=nullable_signal(error.signal), **error.details)
    except EnvelopeError:
        receipt["first_missing_signal"] = "thyrsus-envelope-invalid"
    except (OSError, ValueError, UnicodeError, KeyError, TypeError):
        receipt["first_missing_signal"] = "thyrsus-observation-failed"
    finally:
        if token is not None:
            _envelope.wipe_bytes(token)
        receipt["final"] = {"ok": receipt["ok"], "signal": receipt["first_missing_signal"] or "none",
                            "mutation_performed": receipt["mutation_performed"]}
        successful_noop = receipt["ok"] is True and receipt["mutation_performed"] is False
        if request is not None and verb in WRITES and not successful_noop:
            try:
                _deed(verb, receipt, started)
            except (OSError, ValueError):
                receipt.update(ok=False, first_missing_signal="thyrsus-ledger-unavailable")
                receipt["final"].update(ok=False, signal="thyrsus-ledger-unavailable")
    return emit(_reply(receipt, request, flat_token))
