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
import shlex
import shutil
import signal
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
from agathodaimon.lib.keyman_export.index import KeymanExportError, export_credential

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


class Refusal(Exception):
    def __init__(self, signal, **details):
        super().__init__(signal)
        self.signal = signal
        self.details = details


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
            except KeymanExportError:
                raise Refusal("thyrsus-token-absent") from None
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
    # Read the selected credential for each API call; never forward its bytes.
    with _credential(profile, keyman_only=keyman_only) as (owner, username, password):
        if expected_owner is not None and owner != expected_owner:
            raise Refusal("thyrsus-token-absent")
        connection = _connection()
        headers = {"Accept": "application/json", "Content-Type": "application/json"}
        response = None
        try:
            headers["Authorization"] = "token " + password.decode("ascii")
            body = json.dumps(payload, separators=(",", ":")) if payload is not None else None
            connection.request(method, "/api/v1" + path(owner), body=body, headers=headers)
            response = connection.getresponse()
            status_code = response.status
            if not 200 <= status_code < 300:
                raise Refusal("thyrsus-forge-refused", http_status=status_code)
            content = response.read(MAX_RESPONSE + 1)
            if len(content) > MAX_RESPONSE:
                raise Refusal("thyrsus-forge-refused", http_status=status_code)
            if not content:
                return {}, owner, status_code
            try:
                value = json.loads(content)
            except (ValueError, UnicodeError):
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


def _git(repo, arguments, *, account: pwd.struct_passwd | None = None,
         environment=None, inherited=(), capture=True, http_status=False):
    identity = _git_identity(account)
    env = environment if environment is not None else _git_environment(account)
    try:
        command = [GIT, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", "-C", str(repo), *arguments]
        options: dict[str, Any] = dict(
            env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE if http_status else subprocess.DEVNULL, pass_fds=inherited,
            **identity,
        )
        if not http_status:
            run_options = dict(options)
            run_options.pop("stdout")
            run_options.pop("stderr")
            return nidus_run.run(command, timeout=45, check=False, text=False,
                                 discard_stdout=not capture, discard_stderr=True, **run_options)
        process = nidus_run.popen(command, start_new_session=True, **options)
        status_code: list[int | None] = [None]
        error_stream = process.stderr
        assert error_stream is not None

        def drain():
            window = b""
            while True:
                chunk = error_stream.read(4096)
                if not chunk:
                    return
                window = (window + chunk)[-8192:]
                found = re.search(rb"returned error:\s*([1-5][0-9]{2})", window)
                if found:
                    status_code[0] = int(found.group(1))

        reader = threading.Thread(target=drain, daemon=True)
        reader.start()
        try:
            code = process.wait(timeout=45)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
            process.wait()
            raise
        finally:
            reader.join(timeout=1)
            error_stream.close()
        return SimpleNamespace(returncode=code, stdout=b"", http_status=status_code[0])
    except (OSError, subprocess.SubprocessError):
        raise Refusal("thyrsus-git-failed") from None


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
        raise Refusal("thyrsus-git-failed")
    raw = result.stdout.removesuffix(b"\n")
    if not raw:
        raise Refusal("thyrsus-remote-missing")
    if raw == b"origin":
        # Git can print the remote name when its configured URL is empty.
        configured = _git(repo, ["config", "--null", "--get-all", "remote.origin.url"], account=account)
        if configured.returncode not in (0, 1):
            raise Refusal("thyrsus-git-failed")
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
            ], account=account, environment=environment, inherited=(read_fd,), capture=False, http_status=True)
            if result.returncode != 0:
                if not _reachable():
                    raise Refusal("thyrsus-forge-unreachable")
                if result.http_status is None:
                    raise Refusal("thyrsus-git-failed", git_status=result.returncode)
                raise Refusal("thyrsus-forge-refused", http_status=result.http_status, git_status=result.returncode)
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
        raise Refusal("new-tab-seed-invalid")
    for name in os.listdir(source):
        if name.casefold() == ".git":
            raise Refusal("new-tab-seed-invalid")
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
                raise Refusal("new-tab-seed-invalid")


def _seed_text(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise Refusal("new-tab-seed-invalid")
        text = stream.read(2**22 + 1)
    if not text or len(text) > 2**22:
        raise Refusal("new-tab-seed-invalid")
    return text


def _render_seed(tab_id, display, owner):
    name = "cartridge-" + tab_id
    package_marker = "@@XENIA_PACKAGE_NAME@@"
    tab_marker = "@@XENIA_TAB_ID@@"
    outputs = {}
    for filename in ("Cargo.toml", "Cargo.lock"):
        template = _seed_text(filename + ".in")
        if package_marker not in template or os.path.lexists(filename):
            raise Refusal("new-tab-seed-invalid")
        outputs[filename] = template.replace(package_marker, name)
    css = _seed_text("static/pack.css")
    if tab_marker not in css:
        raise Refusal("new-tab-seed-invalid")
    outputs["static/pack.css"] = css.replace(tab_marker, tab_id)
    manifest = json.loads(_seed_text("cartridge.json"))
    manifest.update(id=tab_id, display=display, proxy_route="/api/tabs/" + tab_id)
    manifest["source"] = {"release_repo": owner + "/" + name, "ref": "main"}
    manifest["install"]["bin"] = "/var/lib/xenia/" + tab_id + "/" + name
    outputs["cartridge.json"] = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"

    workflow = _seed_text(".woodpecker.yml")
    if any("@@XENIA_" in text for text in (*outputs.values(), workflow)):
        raise Refusal("new-tab-seed-invalid")
    cargo = tomllib.loads(outputs["Cargo.toml"])
    lock = tomllib.loads(outputs["Cargo.lock"])
    roots = [p for p in lock["package"] if isinstance(p, dict) and p.get("name") == name and "source" not in p]
    if cargo["package"]["name"] != name or len(roots) != 1:
        raise Refusal("new-tab-seed-invalid")

    for path, text in outputs.items():
        flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        flags |= os.O_CREAT | os.O_EXCL if path in ("Cargo.toml", "Cargo.lock") else 0
        fd = os.open(path, flags, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise Refusal("new-tab-seed-invalid")
            stream.truncate(0)
            stream.write(text)
    for filename in ("Cargo.toml.in", "Cargo.lock.in"):
        os.unlink(filename)


def _seed_tab(seed, directory, tab_id, display, owner):
    # This runs only in the custodian process, including copy, Git, and cleanup.
    if os.geteuid() == 0:
        raise Refusal("new-tab-seed-invalid")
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
        parent = _open_seed_directory(Path(directory))
        stack.callback(os.close, parent)
        if os.fstat(parent).st_uid != os.geteuid():
            raise Refusal("new-tab-into-invalid")
        name = "cartridge-" + tab_id
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            raise Refusal("new-tab-into-invalid") from None
        made = None
        try:
            made = os.stat(name, dir_fd=parent, follow_symlinks=False)
            repo = os.open(name, _SEED_DIRECTORY_FLAGS, dir_fd=parent)
            stack.callback(os.close, repo)
            if not os.path.samestat(os.fstat(repo), made) or made.st_uid != os.geteuid():
                raise Refusal("new-tab-into-invalid")
            _copy_seed_directory(source, repo)
            os.fchdir(repo)
            local = Path(".")
            if _git(local, ["init", "--quiet", "-b", "main", "--template="], capture=False).returncode:
                raise Refusal("thyrsus-git-failed")
            _render_seed(tab_id, display, owner)
            for args in (
                ["remote", "add", "origin", "https://" + FORGE + _forge_repo_path(owner, name) + ".git"],
                ["add", "--all", "--force", "--"],
                ["-c", "user.name=HomeServer", "-c", "user.email=owner@home.arpa", "commit", "--quiet", "-m", "New tab " + tab_id],
            ):
                if _git(local, args, capture=False).returncode:
                    raise Refusal("thyrsus-git-failed")
            head = _git(local, ["rev-parse", "--verify", "HEAD"])
            if head.returncode or not re.fullmatch(rb"[0-9a-f]{40}|[0-9a-f]{64}", head.stdout.strip()):
                raise Refusal("thyrsus-git-failed")
            if not os.path.samestat(os.stat(name, dir_fd=parent, follow_symlinks=False), made):
                raise Refusal("new-tab-into-invalid")
            return head.stdout.decode("ascii").strip()
        except BaseException as error:
            signal_name = error.signal if isinstance(error, Refusal) else "new-tab-seed-invalid"
            # A replaced or unobservable directory is not ours to remove.
            try:
                os.fchdir(parent)
                if made is None or not os.path.samestat(os.stat(name, dir_fd=parent, follow_symlinks=False), made):
                    raise OSError("seed-directory-changed")
                shutil.rmtree(name, dir_fd=parent)
                try:
                    os.stat(name, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    raise Refusal(signal_name, rollback=True) from None
                raise OSError("seed-directory-still-present")
            except OSError:
                raise Refusal(signal_name, rollback=False) from None


def _seed_child():
    try:
        print(_seed_tab(*json.load(sys.stdin)))
    except Refusal as error:
        print(error.signal)
        rollback = error.details.get("rollback")
        raise SystemExit(3 if rollback is True else 4 if rollback is False else 2) from None
    except (AttributeError, KeyError, OSError, OverflowError, RecursionError, TypeError, ValueError):
        print("new-tab-seed-invalid")
        raise SystemExit(2) from None


def _prepare_tab(seed, directory, tab_id, display, owner, account):
    source_root = Path(__file__).resolve().parents[2]
    command = [sys.executable, "-IB", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
               "from agathodaimon.thyrsus._common import _seed_child; _seed_child()", str(source_root)]
    try:
        result = nidus_run.run(command, input=json.dumps([str(seed), str(directory), tab_id, display, owner]),
                               timeout=None, discard_stderr=True, env=_git_environment(account),
                               **_git_identity(account))
    except OSError:
        raise Refusal("new-tab-seed-invalid") from None
    except subprocess.SubprocessError:
        raise Refusal("new-tab-seed-invalid", rollback=False) from None
    if result.returncode:
        signal_name = result.stdout.strip()
        if signal_name not in _SEED_SIGNALS:
            raise Refusal("new-tab-seed-invalid", rollback=False)
        rollback = None if result.returncode == 2 else result.returncode == 3
        raise Refusal(signal_name, rollback=rollback)
    head = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", head):
        raise Refusal("thyrsus-git-failed", rollback=False)
    return head


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _ensure_cartridge_on_homeserver(tab_id, forge_id):
    invalid = {"ok": False, "firstMissingSignal": "woodpecker-homeserver-invalid-reply"}
    request = HTTPRequest(
        HOMESERVER_ENSURE_CARTRIDGE,
        data=json.dumps({"id": tab_id, "forge_remote_id": forge_id}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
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
        return {"ok": False, "firstMissingSignal": "woodpecker-homeserver-unreachable"}
    except http.client.HTTPException:
        return invalid
    try:
        data = json.loads(body) if len(body) <= MAX_RESPONSE else None
    except (ValueError, RecursionError):
        return invalid
    if not isinstance(data, dict) or type(data.get("ok")) is not bool:
        return invalid
    signal = data.get("firstMissingSignal")
    ok = (200 <= status < 300 and data["ok"] is True
          and data.get("activated") is True and data.get("secret_seeded") is True)
    if not isinstance(signal, str) or not signal or (not ok and signal == "none"):
        return invalid
    return {"ok": ok, "firstMissingSignal": signal}


def _new_tab(payload, profile, receipt):
    from agathodaimon.woodpecker import _ci

    tab_id = payload.get("id")
    if not isinstance(tab_id, str) or not _ci.SLUG.fullmatch(tab_id):
        raise Refusal("new-tab-id-invalid")
    into = payload.get("into")
    try:
        if not isinstance(into, str) or not os.path.isabs(into):
            raise ValueError()
        directory = Path(into).resolve(strict=True)
        if not directory.is_dir():
            raise ValueError()
        account = _repo_account(directory, profile, "new-tab-into-invalid")
        if account is None and directory.stat().st_uid != os.geteuid():
            raise ValueError()
        repo = directory / ("cartridge-" + tab_id)
        if os.path.lexists(repo):
            raise ValueError()
    except (OSError, ValueError, KeyError, Refusal):
        raise Refusal("new-tab-into-invalid") from None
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
        raise Refusal("forge-unreachable")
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
            receipt["mutationPerformed"] = None
            receipt["path"] = str(repo)
            receipt["attempt"].append({"step": "seed", "ok": None})
        raise Refusal(error.signal) from None
    receipt["path"] = str(repo)
    receipt["mutationPerformed"] = True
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
    receipt["next"] = [
        "Activate " + repo.name + " in Woodpecker",
        "Add FORGEJO_TOKEN to its Woodpecker secrets, then push or merge a change to main to build the first Release",
        "When the first Release is ready, turn on Admin Mode on your HomeServer, press +, choose Add a tab, "
        "under Install a custom tab paste " + receipt["repo_url"] + " into Git repository link, and press Install tab.",
    ]
    ensure_ci = None
    if profile in _ci.HOME_SERVER:
        ensure_ci = partial(_ci.ensure_cartridge_for_tab, profile=profile, expected_owner=owner)
    elif profile in _ci.HOME_SI:
        ensure_ci = _ensure_cartridge_on_homeserver

    retry_ci = False
    if ensure_ci is not None:
        ci = ensure_ci(tab_id, forge_id)
        retry_ci = ci["firstMissingSignal"] == "woodpecker-empty-repo-activation-refused"
        receipt.update(ci_activated=ci["ok"], ci_reason="woodpecker-ready-before-push" if ci["ok"] else ci["firstMissingSignal"])
    else:
        receipt["ci_reason"] = "woodpecker-homeserver-only"
    if receipt["ci_activated"]:
        receipt["next"] = receipt["next"][-1:]

    _push(repo, "main", profile, owner, repo.name, account=account, source_ref=head, **api_auth)
    receipt["attempt"].append({"step": "push", "ok": True})
    if ensure_ci is not None and retry_ci:
        ci = ensure_ci(tab_id, forge_id)
        if ci["ok"]:
            try:
                _ci.redeliver_initial_push(tab_id, owner, forge_id)
            except _ci.Refusal as error:
                receipt["ci_reason"] = error.signal
            else:
                receipt.update(ci_activated=True, ci_reason="woodpecker-push-webhook-queued", next=receipt["next"][-1:])
        else:
            receipt["ci_reason"] = ci["firstMissingSignal"]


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
    if original_branch.returncode not in {0, 1} or (original_branch.returncode and original_head.returncode):
        raise Refusal("thyrsus-git-failed")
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
            raise Refusal("thyrsus-git-failed")
        if configured.returncode == 1 or not configured.stdout.strip():
            author_config.extend(("-c", field + "=" + default))

    receipt["branch"] = branch
    receipt["observed"] = {"worktree": True}
    for step, command in (("branch", ["switch", "--quiet", "-c", branch]),
                          ("stage", ["add", "--all", "--"])):
        if _git(repo, command, account=account, capture=False).returncode != 0:
            raise Refusal("thyrsus-git-failed")
        receipt["mutationPerformed"] = True
        receipt["attempt"].append({"step": step, "ok": True})
    difference = _git(repo, ["diff", "--cached", "--quiet", "--exit-code"], account=account)
    if difference.returncode == 0:
        if _git(repo, restore, account=account, capture=False).returncode != 0:
            raise Refusal("thyrsus-git-failed")
        receipt["attempt"].append({"step": "restore-original", "ok": True})
        if original_head.returncode == 0:
            if _git(repo, ["branch", "--delete", "--", branch], account=account, capture=False).returncode != 0:
                raise Refusal("thyrsus-git-failed")
            receipt["attempt"].append({"step": "delete-empty-branch", "ok": True})
        receipt["mutationPerformed"] = False
        raise Refusal("thyrsus-nothing-to-propose")
    if difference.returncode != 1:
        raise Refusal("thyrsus-git-failed")
    receipt["mutationPerformed"] = True
    if _git(repo, [*author_config, "commit", "--quiet", "-m", message], account=account, capture=False).returncode != 0:
        raise Refusal("thyrsus-git-failed")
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
    receipt["mutationPerformed"] = None
    _api(profile, "POST", lambda _: path + "/merge", {"Do": "merge"})
    receipt["mutationPerformed"] = True
    receipt["attempt"].append({"step": "merge", "ok": True})
    pull, _, status_code = _api(profile, "GET", lambda _: path)
    merged_sha = pull.get("merge_commit_sha")
    if pull.get("merged") is not True or not isinstance(merged_sha, str) or not re.fullmatch(r"[0-9a-fA-F]{40,64}", merged_sha):
        raise Refusal("thyrsus-merge-unobserved", http_status=status_code)
    receipt["merged_sha"] = merged_sha
    receipt["attempt"].append({"step": "merged-readback", "ok": True})


def _set_token(token: bytearray | None, profile, receipt):
    _vault()
    if os.environ.get("AGATHODAIMON_SCRATCH_ROOT") is not None:
        raise Refusal("thyrsus-token-absent")
    if not token or len(token) > 511:
        raise Refusal("thyrsus-token-absent")
    if any(byte in token for byte in b'\0\r\n"'):
        raise Refusal("thyrsus-token-invalid")
    if profile != "homeserver":
        if not re.fullmatch(rb"[0-9a-fA-F]{40}", token):
            raise Refusal("thyrsus-token-invalid")
    outcome = store_key(SERVICE, token, username="owner", replace=True)
    receipt["mutationPerformed"] = outcome.mutation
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
    if request.envelope and request.secret_fields:
        # Format the already projected echo as before. The legacy flat sender
        # also saw the redaction placeholder at the top of its echoed object.
        raw_echo = json.loads(reply["raw_envelope"])
        if flat_token:
            raw_echo = {"token": REDACTED, **raw_echo}
            reply["envelope"] = {"token": REDACTED, **reply["envelope"]}
        reply["raw_envelope"] = json.dumps(raw_echo)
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
    receipt = {"ok": False, "firstMissingSignal": "none",
               "mutationPerformed": False, "observed": None, "could-change": [], "attempt": []}
    if verb == "propose":
        receipt.update(branch=None, pr_url=None)
    if verb == "admit":
        receipt.update(merged_sha=None)
    if verb == "forge":
        receipt.update(forge=FORGE, token_present=False, reachable=False)
    if verb == "new-tab":
        receipt.update(repo_url=None, path=None, next=[], ci_activated=False, ci_reason="woodpecker-not-attempted")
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
                    # A non-string token retains the setter's missing-token and
                    # vault precedence without accepting it as an ordinary field.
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
        signal_name = ("forge-unreachable" if verb == "new-tab" and error.signal == "thyrsus-forge-unreachable"
                       else error.signal)
        receipt.update(firstMissingSignal=signal_name, **error.details)
    except EnvelopeError:
        receipt["firstMissingSignal"] = "thyrsus-envelope-invalid"
    except (OSError, ValueError, UnicodeError, KeyError, TypeError):
        receipt["firstMissingSignal"] = "thyrsus-observation-failed"
    finally:
        if token is not None:
            _envelope.wipe_bytes(token)
        receipt["final"] = {"ok": receipt["ok"], "signal": receipt["firstMissingSignal"],
                            "mutationPerformed": receipt["mutationPerformed"]}
        successful_noop = receipt["ok"] is True and receipt["mutationPerformed"] is False
        if request is not None and verb in WRITES and not successful_noop:
            try:
                _deed(verb, receipt, started)
            except (OSError, ValueError):
                receipt.update(ok=False, firstMissingSignal="thyrsus-ledger-unavailable")
                receipt["final"].update(ok=False, signal="thyrsus-ledger-unavailable")
    return emit(_reply(receipt, request, flat_token))
