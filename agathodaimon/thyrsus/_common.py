"""The household commit staff; Forgejo owns all review state."""
from __future__ import annotations

import contextlib
from dataclasses import replace
import http.client
import importlib
import io
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import signal
import ssl
import stat
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote
import uuid

from agathodaimon import _envelope
from agathodaimon._envelope import (
    EnvelopeError, Request, appliance_runtime_path, attach, read,
)
from agathodaimon.lib.keyman_custody.common import REDACTED, _scrub
from agathodaimon._nidus.receipt import emit, now_iso
from agathodaimon._nidus import run as nidus_run
from agathodaimon.lib.keyman_export.index import KeymanExportError, export_credential

FORGE = "git.home.arpa"
SERVICE = "forgejo_token"
VAULT_TOKEN = "/vault/.keys/" + SERVICE + ".key"
ROOT_TOKEN = "/etc/default/forgejo"
VERBS = ("propose", "admit", "forge-token", "forge", "new-tab")
WRITES = frozenset(("propose", "admit", "forge-token", "new-tab"))
MAX_INPUT = 65536
MAX_RESPONSE = 65536
GIT = "/usr/bin/git"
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


def _rooted(path):
    # Use the same isolated-root coordinate as the staff's config/profile reader.
    config = appliance_runtime_path("config")
    root = config.parents[2]
    target = root / path.lstrip("/")
    scratch = os.environ.get("AGATHODAIMON_SCRATCH_ROOT")
    if scratch is not None:
        requested = Path(scratch)
        if (not requested.is_absolute() or requested != requested.resolve()
                or requested == Path("/") or root != requested
                or not target.parent.resolve().is_relative_to(requested)):
            raise OSError("scratch-path-outside-root")
    return target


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


def _credential_bytes(profile):
    username = bytearray()
    password = bytearray()
    exported_username = exported_password = None
    try:
        seat = _credential_seat()
        if seat is None:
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


def _api(profile, method, path, payload=None):
    # Read the selected credential for each API call; never forward its bytes.
    with _credential(profile) as (owner, username, password):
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


def _push(repo, branch, profile, namespace, repo_name, *, account: pwd.struct_passwd | None = None):
    if os.geteuid() == 0 and account is None:
        raise Refusal("thyrsus-repo-not-a-worktree")
    with _credential(profile) as (_, username, password):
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
                "push", "--quiet", "--", remote, branch + ":refs/heads/" + branch,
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


def _open_seed_dir(
    repo: Path,
    subdirs: tuple[str, ...],
    account: pwd.struct_passwd | None,
    *,
    optional: bool = False,
) -> int | None:
    if os.geteuid() == 0 and account is None:
        raise Refusal("new-tab-seed-invalid")
    fd = -1
    try:
        if not repo.is_absolute():
            raise Refusal("new-tab-seed-invalid")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open("/", flags)
        for part in repo.parts[1:]:
            if not part or part in (".", ".."):
                raise Refusal("new-tab-seed-invalid")
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise Refusal("new-tab-seed-invalid")
        if account is not None and info.st_uid != account.pw_uid:
            raise Refusal("new-tab-seed-invalid")
        for part in subdirs:
            try:
                next_fd = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                if optional:
                    return None
                raise Refusal("new-tab-seed-invalid") from None
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise Refusal("new-tab-seed-invalid")
            if account is not None and info.st_uid != account.pw_uid:
                raise Refusal("new-tab-seed-invalid")
        result = fd
        fd = -1
        return result
    except Refusal:
        raise
    except OSError:
        raise Refusal("new-tab-seed-invalid") from None
    finally:
        if fd >= 0:
            os.close(fd)


def _update_seed_file(
    repo: Path,
    relative: tuple[str, ...],
    account: pwd.struct_passwd | None,
    transform,
    *,
    optional: bool = False,
) -> None:
    if os.geteuid() == 0 and account is None:
        raise Refusal("new-tab-seed-invalid")
    dir_fd = _open_seed_dir(repo, relative[:-1], account, optional=optional)
    if dir_fd is None:
        return
    fd = -1
    try:
        try:
            fd = os.open(relative[-1], os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except FileNotFoundError:
            if optional:
                return
            raise Refusal("new-tab-seed-invalid") from None
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise Refusal("new-tab-seed-invalid")
        if account is not None and info.st_uid != account.pw_uid:
            raise Refusal("new-tab-seed-invalid")
        chunks = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        old_text = b"".join(chunks).decode("utf-8")
        new_text = transform(old_text)
        if new_text is None or new_text == old_text:
            return
        encoded = new_text.encode("utf-8")
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            count = os.write(fd, view[written:])
            if count <= 0:
                raise OSError("short-write")
            written += count
    except Refusal:
        raise
    except (OSError, UnicodeError):
        raise Refusal("new-tab-seed-invalid") from None
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dir_fd)


def _seed_tab(repo, tab_id, display, owner, *, account: pwd.struct_passwd | None = None):
    if os.geteuid() == 0 and account is None:
        raise Refusal("new-tab-seed-invalid")
    repo_path = Path(repo)
    name = "cartridge-" + tab_id

    def update_manifest(text: str) -> str:
        try:
            manifest = json.loads(text)
            manifest.update(id=tab_id, display=display, proxy_route="/api/tabs/" + tab_id)
            manifest["source"] = {"release_repo": owner + "/" + name, "ref": "main"}
            manifest["install"]["bin"] = "/var/lib/xenia/" + tab_id + "/" + name
        except (ValueError, KeyError, TypeError, AttributeError):
            raise Refusal("new-tab-seed-invalid") from None
        return json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"

    _update_seed_file(repo_path, ("cartridge.json",), account, update_manifest)

    def update_cargo(text: str) -> str:
        if 'name = "cartridge-test"' not in text:
            raise Refusal("new-tab-seed-invalid")
        return text.replace('name = "cartridge-test"', 'name = "' + name + '"')

    for filename in ("Cargo.toml", "Cargo.lock"):
        _update_seed_file(repo_path, (filename,), account, update_cargo)

    _update_seed_file(
        repo_path,
        ("static", "pack.css"),
        account,
        lambda text: text.replace('data-pane-panel="test"', 'data-pane-panel="' + tab_id + '"'),
        optional=True,
    )
    # The example's GitHub mirror job is specific to its own public repository.
    marker = "\n  - name: github-latest\n"
    _update_seed_file(
        repo_path,
        (".woodpecker.yml",),
        account,
        lambda text: text.split(marker, 1)[0] + "\n" if marker in text else None,
    )


def _new_tab(payload, profile, receipt):
    tab_id = payload.get("id")
    if not isinstance(tab_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,38}[a-z0-9]", tab_id):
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
    with _credential(profile):
        pass
    if not _reachable():
        raise Refusal("forge-unreachable")
    try:
        _api(profile, "GET", lambda owner: _repo_api(owner, repo.name))
    except Refusal as error:
        if error.signal == "thyrsus-forge-unreachable":
            raise Refusal("forge-unreachable") from None
        if error.signal != "thyrsus-forge-refused" or error.details.get("http_status") != 404:
            raise
    else:
        raise Refusal("new-tab-repo-exists")
    receipt["attempt"].append({"step": "create-repository", "ok": None})
    receipt["mutationPerformed"] = None
    _, owner, _ = _api(profile, "POST", lambda owner: "/user/repos", {
        "name": repo.name, "private": True, "default_branch": "main", "auto_init": False,
    })
    receipt["attempt"][-1]["ok"] = True
    receipt["mutationPerformed"] = True
    receipt["repo_url"] = "https://" + FORGE + "/" + quote(owner, safe="") + "/" + repo.name
    receipt["path"] = str(repo)
    receipt["next"] = [
        "Activate " + repo.name + " in Woodpecker",
        "Add FORGEJO_TOKEN to its Woodpecker secrets",
        "When the first Release is ready, add the tab in your HomeServer: press +, choose Make one, and add " + owner + "/" + repo.name + ".",
    ]
    if _git(directory, ["clone", "--quiet", "--branch", "main", "--", "https://github.com/homeserversltd/xenia-hello-world-example", str(repo)], account=account, capture=False).returncode:
        raise Refusal("new-tab-clone-failed")
    receipt["attempt"].append({"step": "clone-example", "ok": True})
    _seed_tab(repo, tab_id, display, owner, account=account)
    receipt["attempt"].append({"step": "seed", "ok": True})
    for step, args in (
        ("origin", ["remote", "set-url", "origin", receipt["repo_url"] + ".git"]),
        ("stage", ["add", "--all", "--"]),
        ("commit", ["-c", "user.name=HomeServer", "-c", "user.email=owner@home.arpa", "commit", "--quiet", "-m", "New tab " + tab_id]),
    ):
        if _git(repo, args, account=account, capture=False).returncode:
            raise Refusal("thyrsus-git-failed")
        receipt["attempt"].append({"step": step, "ok": True})
    _push(repo, "main", profile, owner, repo.name, account=account)
    receipt["attempt"].append({"step": "push", "ok": True})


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
    # Keep Keyman's private, stdin-only handoff separate from Thyrsus intake.
    with io.BytesIO(token) as source, io.StringIO() as output, io.StringIO() as errors:
        previous = getattr(sys, "stdin")
        try:
            setattr(sys, "stdin", source)
            setter = importlib.import_module("agathodaimon.keyman.newkey.index")
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status_code = setter.main([SERVICE, "--username", "owner", "--pword", "-", "--replace"])
        finally:
            setattr(sys, "stdin", previous)
            with source.getbuffer() as buffer:
                buffer[:] = b"\0" * len(buffer)
        backend = json.loads(output.getvalue())
    receipt["mutationPerformed"] = backend.get("mutationPerformed")
    if status_code != 0 or backend.get("ok") is not True:
        signal = backend.get("firstMissingSignal", "")
        if signal.endswith(("non-root", "root-required", "uninitialized-system")):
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
        receipt.update(repo_url=None, path=None, next=[])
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
            receipt["could-change"] = ["create-repository", "clone-example", "seed", "commit", "push"]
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
