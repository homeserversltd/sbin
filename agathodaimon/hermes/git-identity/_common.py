"""Read and edit the two accounts' Git author fields using Git itself."""
from __future__ import annotations

import os
from pathlib import Path
import pwd
import stat
import subprocess

from agathodaimon._envelope import appliance_runtime_path

ACCOUNTS = ("hermes", "owner")
FIELDS = ("name", "email")


class InvalidIdentity(ValueError):
    pass


def root() -> Path:
    return appliance_runtime_path("config").parents[2]


def _config(root: Path, user: str) -> Path:
    return root / "home" / user / ".gitconfig"


def _account(root: Path, user: str) -> pwd.struct_passwd | None:
    return pwd.getpwnam(user) if os.geteuid() == 0 and root == Path("/") else None


def _check_home(path: Path) -> None:
    if path.parent.resolve(strict=True) != path.parent or not path.parent.is_dir():
        raise ValueError("Git config needs an existing, non-symlink home")


def _check_file(info: os.stat_result) -> None:
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Git config is not a regular, single-link file")


def _has_config(path: Path) -> bool:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    _check_file(info)
    return True


def _git_config(path: Path, account: pwd.struct_passwd | None, *args: str):
    # Do not let a root Git process act on a user-controlled file or follow
    # include directives; only the fixed file and keys belong to this stop.
    identity = {} if account is None else {
        "user": account.pw_uid, "group": account.pw_gid, "extra_groups": [],
    }
    return subprocess.run(
        ["/usr/bin/git", "config", "--file", str(path), "--no-includes", *args],
        cwd="/", env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=5, **identity,
    )


def read_identity(root: Path, user: str) -> dict[str, str]:
    path = _config(root, user)
    identity: dict[str, str] = {field: "" for field in FIELDS}
    if not _has_config(path):
        return identity
    _check_home(path)
    account = _account(root, user)
    for field in FIELDS:
        result = _git_config(path, account, "--null", "--get", f"user.{field}")
        if result.returncode == 0:
            identity[field] = result.stdout.removesuffix(b"\0").decode("utf-8")
        elif result.returncode != 1 or result.stderr:
            raise OSError("Git config read failed")
    return identity


def _set_metadata(path: Path, account: pwd.struct_passwd | None) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        _check_file(info)
        if account is not None:
            if info.st_uid != account.pw_uid:
                raise PermissionError("Git config owner changed during write")
            os.fchown(fd, account.pw_uid, account.pw_gid)
        os.fchmod(fd, 0o644)
    finally:
        os.close(fd)


def write_identity(root: Path, name: str, email: str, files: list[str]) -> None:
    targets = [(_config(root, user), _account(root, user)) for user in ACCOUNTS]
    for path, _ in targets:
        _check_home(path)
        _has_config(path)
    for path, account in targets:
        for field, value in zip(FIELDS, (name, email)):
            if _git_config(path, account, "--", f"user.{field}", value).returncode != 0:
                raise OSError("Git config write failed")
            # A later key or account can fail after Git has written this file.
            if field == "name":
                files.append(str(path))
        _set_metadata(path, account)


def _invalid_text(value: str) -> bool:
    return any(c < "\x20" or c == "\x7f" or "\ud800" <= c <= "\udfff" for c in value)


def validate(name: object, email: object) -> tuple[str, str]:
    if not isinstance(name, str) or not isinstance(email, str):
        raise InvalidIdentity("git-identity-input-invalid")
    clean_name, clean_email = name.strip(), email.strip()
    if not clean_name or _invalid_text(name):
        raise InvalidIdentity("git-identity-name-invalid")
    local, _, domain = clean_email.partition("@")
    if (not local or not domain or "@" in domain or _invalid_text(email)
            or any(c.isspace() for c in clean_email)):
        raise InvalidIdentity("git-identity-email-invalid")
    return clean_name, clean_email