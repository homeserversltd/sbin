"""Config and keyed prior-state custody for the default Hermes profile."""
from __future__ import annotations

from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
import grp
import json
import os
from pathlib import Path
import pwd
import sqlite3
import stat
import subprocess
from urllib.parse import parse_qsl, urlsplit

import yaml

from agathodaimon._envelope import appliance_runtime_path
from agathodaimon._nidus.lock import LockUnavailable, held_dir
from agathodaimon._nidus.privilege import account_switch_prefix
from agathodaimon._nidus.run import run
from agathodaimon._nidus.unit import systemctl
from agathodaimon._nidus.write import atomic_replace_at

LOCAL_BRAIN_BASE_URL = "http://127.0.0.1:8100/v1"
LOCAL_BRAIN_PROVIDER = "custom"
LOCAL_BRAIN_MODEL = ""
STATE_ERRORS = (OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error, yaml.YAMLError)
_PROFILE = "default"
_CONFIG = "config.yaml"
_BLOCKS = ("model", "delegation", "auxiliary")
# model_json is NOT NULL in SQLite. A JSON array is not a Hermes model setting.
_NO_MODEL_JSON = "[]"
_CREDENTIAL_KEYS = frozenset({
    "api_key", "apikey", "x_api_key", "authorization", "proxy_authorization", "cookie",
    "password", "passphrase", "secret", "client_secret", "credentials", "private_key", "key",
    "token", "access_token", "refresh_token", "auth_token", "oauth_token", "bearer_token",
})


def root() -> Path:
    return appliance_runtime_path("config").parents[2]


@contextmanager
def _hermes_home(target_root: Path, *, shared: bool):
    # Anchor both the read and replacement to the same directory inode. The
    # directory lock serializes these stops without a new lockfile or store.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for name in (target_root / "home/hermes").parts[1:]:
            try:
                child_fd = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                yield None
                return
            os.close(fd)
            fd = child_fd
        # held_dir must open the final component with O_NOFOLLOW, relative to
        # the same verified parent, not walk an unpinned absolute name again.
        entry = Path(f"/proc/self/fd/{fd}") / ".hermes"
        # Independent opens contend on the kernel inode; shared readers must
        # not contend on a process-local exclusive mutex.
        lock_name = f"hermes-model-home:{fd}"
        with ExitStack() as locks:
            try:
                home = locks.enter_context(held_dir(lock_name, path=entry, shared=shared, blocking=False))
            except LockUnavailable:
                try:
                    entry.lstat()
                except FileNotFoundError:
                    home = None
                else:
                    raise
            yield home
    finally:
        os.close(fd)


def _lstat(home: int, name: str) -> os.stat_result | None:
    try:
        return os.lstat(name, dir_fd=home)
    except FileNotFoundError:
        return None


def _read_config(home: int | None) -> tuple[dict, os.stat_result | None]:
    if home is None:
        return {}, None
    try:
        fd = os.open(_CONFIG, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=home)
    except FileNotFoundError:
        return {}, None
    with os.fdopen(fd, encoding="utf-8") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Hermes config must be a regular, single-link file")
        value = yaml.safe_load(stream)
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise ValueError("Hermes config must be a mapping")
    return value, info


def _brain_slot_model(target_root: Path) -> str | None:
    try:
        value = json.loads((target_root / "etc/appliance/config.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    for name in ("local_ai", "slots", "brain", "model"):
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValueError("invalid brain slot configuration")
        value = value.get(name)
    if value is not None and not isinstance(value, str):
        raise ValueError("invalid brain slot model")
    return value if value and value.strip() else None


def _credential_key(key) -> bool:
    return isinstance(key, str) and key.lower().replace("-", "_") in _CREDENTIAL_KEYS


def _credential_url(value: str) -> bool:
    if "://" not in value:
        return False
    url = urlsplit(value)
    return url.username is not None or any(
        _credential_key(key) for part in (url.query, url.fragment) for key, _ in parse_qsl(part)
    )


def _public_text(value) -> str:
    return value if isinstance(value, str) and not _credential_url(value) else ""


def is_local_brain(model_cfg) -> bool:
    return (isinstance(model_cfg, dict) and model_cfg.get("provider") == LOCAL_BRAIN_PROVIDER
            and isinstance(base_url := model_cfg.get("base_url"), str)
            and base_url.rstrip("/") == LOCAL_BRAIN_BASE_URL)


def model_facts(config: dict) -> dict:
    cfg = config.get("model")
    if isinstance(cfg, dict):
        provider, model, base_url = (_public_text(cfg.get(key)) for key in ("provider", "default", "base_url"))
    else:
        provider, model, base_url = "", _public_text(cfg), ""
    return {"use_local_brain": is_local_brain(cfg), "provider": provider, "model": model, "base_url": base_url}


def _db_path(target_root: Path) -> Path:
    return target_root / "var/lib/caduceus/hermes_pilot.sqlite3"


def _has_db(path: Path) -> bool:
    if path.parent.resolve() != path.parent:
        raise ValueError("unsafe Hermes snapshot directory")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("invalid Hermes snapshot store")
    return True


def _connect(path: Path, mode: str) -> sqlite3.Connection:
    return sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True, isolation_level=None)


def _has_table(db: sqlite3.Connection) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='snapshots'").fetchone() is not None


def _saved_config_present(path: Path) -> bool:
    if not _has_db(path):
        return False
    with closing(_connect(path, "ro")) as db:
        return _has_table(db) and db.execute("SELECT 1 FROM snapshots WHERE profile=?", (_PROFILE,)).fetchone() is not None


def read_state(target_root: Path) -> dict:
    with _hermes_home(target_root, shared=True) as home:
        config, _ = _read_config(home)
        return dict(model_facts(config),
                    auth_present=home is not None and _lstat(home, "auth.json") is not None,
                    saved_config_present=_saved_config_present(_db_path(target_root)),
                    brain_slot_model=_public_text(_brain_slot_model(target_root)) or None)


def _non_secret(value):
    if isinstance(value, dict):
        return {key: _non_secret(child) for key, child in value.items() if not _credential_key(key)}
    if isinstance(value, list):
        return [_non_secret(child) for child in value]
    if isinstance(value, str) and _credential_url(value):
        raise ValueError("cannot snapshot a credential-bearing URL")
    return value


def _snapshot_json(value) -> str:
    data = _non_secret(value)
    raw = json.dumps(data, allow_nan=False)
    if json.loads(raw) != data:
        raise ValueError("Hermes snapshot is not lossless JSON data")
    return raw


def _save_config(path: Path, config: dict) -> None:
    model = config.get("model")
    if model is not None and not isinstance(model, (dict, str)):
        raise ValueError("invalid Hermes model setting")
    row = (_PROFILE, _snapshot_json(model) if "model" in config else _NO_MODEL_JSON,
           *(_snapshot_json(config[key]) if key in config else None for key in _BLOCKS[1:]),
           datetime.now(timezone.utc).isoformat())
    if not _has_db(path):
        path.parent.mkdir(parents=True, exist_ok=True)
    with closing(_connect(path, "rwc")) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS snapshots (
                   profile TEXT PRIMARY KEY, model_json TEXT NOT NULL,
                   delegation_json TEXT, auxiliary_json TEXT, saved_at TEXT NOT NULL)""")
        db.execute("INSERT OR REPLACE INTO snapshots VALUES (?, ?, ?, ?, ?)", row)


def _auto_provider(config: dict) -> dict:
    return {**{key: value for key, value in config.items()
               if key not in ("model", "base_url") and not _credential_key(key)}, "provider": "auto"}


def _local_config(config: dict) -> dict:
    updated = dict(config, model={"default": LOCAL_BRAIN_MODEL, "provider": LOCAL_BRAIN_PROVIDER,
                                  "base_url": LOCAL_BRAIN_BASE_URL})
    if isinstance(delegation := config.get("delegation"), dict):
        updated["delegation"] = _auto_provider(delegation)
    if isinstance(auxiliary := config.get("auxiliary"), dict):
        updated["auxiliary"] = {key: _auto_provider(value) if isinstance(value, dict) else value
                                for key, value in auxiliary.items()}
    return updated


def _file_version(info: os.stat_result | None):
    return None if info is None else (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _replace_config(target_root: Path, home: int, before: os.stat_result | None, config: dict, receipt: dict) -> None:
    owner = None
    if target_root == Path("/") and os.geteuid() == 0:
        owner = (pwd.getpwnam("hermes").pw_uid, grp.getgrnam("hermes").gr_gid)
    facts = model_facts(config)
    data = yaml.safe_dump(config, sort_keys=False, allow_unicode=True).encode("utf-8")
    if _file_version(before) != _file_version(_lstat(home, _CONFIG)):
        raise OSError("Hermes config changed during toggle")
    atomic_replace_at(home, _CONFIG, data, 0o600, owner, prefix=f".{_CONFIG}.")
    receipt.update(facts, mutation_performed=True)
    os.fsync(home)


def _restore_config(path: Path, target_root: Path, home: int, before: os.stat_result | None,
                    config: dict, receipt: dict) -> bool:
    if not _has_db(path):
        return False
    with closing(_connect(path, "rw")) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if not _has_table(db):
            return False
        row = db.execute("SELECT model_json, delegation_json, auxiliary_json FROM snapshots WHERE profile=?",
                         (_PROFILE,)).fetchone()
        if row is None:
            return False
        for key, raw in zip(_BLOCKS, row):
            if raw is None or (key == "model" and raw == _NO_MODEL_JSON):
                config.pop(key, None)
            else:
                value = json.loads(raw)
                if json.loads(_snapshot_json(value)) != value:
                    raise ValueError("invalid Hermes snapshot data")
                config[key] = value
        receipt["attempt"]["attempted"] = True
        _replace_config(target_root, home, before, config, receipt)
        # Keep the snapshot if replacement or directory sync fails.
        db.execute("DELETE FROM snapshots WHERE profile=?", (_PROFILE,))
    return True


def _restart_gateway() -> None:
    account = pwd.getpwnam("hermes")
    prefix = account_switch_prefix(account) if os.geteuid() != account.pw_uid else []

    def runner(command):
        return run([*prefix, "/usr/bin/env", f"XDG_RUNTIME_DIR=/run/user/{account.pw_uid}", *command],
                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}, stdin=subprocess.DEVNULL,
                   timeout=15, discard_stdout=True, discard_stderr=True, kill_group=True, check=True)

    systemctl("--user", "restart", "hermes-gateway.service", runner=runner)


def set_state(target_root: Path, use_local_brain: bool, restart_gateway: bool, receipt: dict) -> str:
    with _hermes_home(target_root, shared=False) as home:
        config, before = _read_config(home)
        receipt.update(model_facts(config))
        if use_local_brain and not _brain_slot_model(target_root):
            return "hermes-local-brain-slot-empty"
        if use_local_brain != receipt["use_local_brain"]:
            if home is None:
                raise FileNotFoundError("Hermes profile directory is absent")
            path = _db_path(target_root)
            if use_local_brain:
                receipt["attempt"]["attempted"] = True
                # Commit the prior state first: a crash must not strand a local
                # config with no way home. A failed replace leaves the row safe.
                _save_config(path, config)
                _replace_config(target_root, home, before, _local_config(config), receipt)
            elif not _restore_config(path, target_root, home, before, config, receipt):
                return "hermes-local-brain-snapshot-missing"
        if restart_gateway and target_root == Path("/"):
            # Also allow an explicit live retry after a prior restart failure.
            receipt["attempt"]["attempted"] = True
            try:
                _restart_gateway()
            except (OSError, KeyError, subprocess.SubprocessError):
                return "hermes-local-brain-gateway-restart-failed"
            receipt["gateway_restarted"] = True
    return "none"
