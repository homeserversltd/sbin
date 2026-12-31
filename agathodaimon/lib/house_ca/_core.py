"""Household CA paths, shared primitives, and durable state custody."""
from __future__ import annotations

import contextlib
import grp
import json
import os
import pwd
import ssl
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from agathodaimon._nidus import unit, write as nidus_write
from agathodaimon._nidus.lock import LockUnavailable, held_dir
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.receipt_fields import nullable_signal


SCHEMA = "caduceus.household.tls.v1"
PLATFORMS = {"windows", "android", "chromeos", "linux", "macos"}
CSR_MAX_BYTES = 64 * 1024


def _root() -> Path:
    return Path(os.environ.get("CADUCEUS_ROOT", "/"))


def _path(env: str, absolute: str) -> Path:
    override = os.environ.get(env)
    return Path(override) if override else _root() / absolute.lstrip("/")


def cert_dir() -> Path:
    return _path("CADUCEUS_CERT_DIR", "/var/lib/caduceus/certs")


def state_path() -> Path:
    return _path("CADUCEUS_STATE_PATH", "/var/lib/caduceus/state.json")


@contextlib.contextmanager
def house_ca_lock():
    """One house-ca mutation at a time, locked on the state directory itself (no new file)."""
    directory = state_path().parent
    directory.mkdir(parents=True, exist_ok=True)
    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(held_dir("house-ca", path=directory, blocking=False))
        except LockUnavailable as error:
            cause = error.__context__
            if isinstance(cause, OSError) and not isinstance(cause, BlockingIOError):
                raise cause from None
            raise RuntimeError("agathodaimon-house-ca-busy") from error
        yield


def _run(command: list[str], timeout=None) -> subprocess.CompletedProcess[str]:
    return nidus_run(command, check=True, timeout=timeout)


def _reload_nginx() -> subprocess.CompletedProcess[str]:
    def run_reload(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        # Keep PATH-based runners for this stop unless the shared override is set.
        binary = argv[0] if os.environ.get("CADUCEUS_SYSTEMCTL_BIN") else Path(argv[0]).name
        return _run([binary, *argv[1:]], timeout=30)

    return unit.reload_or_restart("nginx", runner=run_reload)


def _profile_path() -> Path:
    override = os.environ.get("CADUCEUS_APPLIANCE_PROFILE_PATH")
    return Path(override) if override else appliance_runtime_path("profile")


def _fingerprint(path: Path, encoding: str = "pem") -> str:
    command = ["openssl", "x509"]
    if encoding == "der":
        command.extend(["-inform", "DER"])
    command.extend(["-in", str(path), "-noout", "-fingerprint", "-sha256"])
    return _run(command).stdout.strip().split("=", 1)[-1]


def _not_after(path: Path) -> str:
    return _run(["openssl", "x509", "-in", str(path), "-noout", "-enddate"]).stdout.strip().removeprefix("notAfter=")


def _expiry_time(not_after: str) -> datetime:
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), timezone.utc)


def _days_remaining(expiry: datetime) -> int:
    # timedelta.days floors in UTC, including for already expired certificates.
    return (expiry - datetime.now(timezone.utc)).days


def _leaf_stem(identity: str) -> str:
    return identity.replace("*", "wildcard").replace("/", "_")


def _profile() -> str:
    from agathodaimon.carapace import normalize_profile
    path = _profile_path()
    try:
        profile = json.loads(path.read_text())
        if isinstance(profile, dict):
            value = profile.get("profile")
            if isinstance(value, str) and value.strip():
                return normalize_profile(value.strip())
    except (OSError, UnicodeError, json.JSONDecodeError):
        pass
    return normalize_profile(os.environ.get("CADUCEUS_PROFILE", "homeserver"))


def _headless_profile() -> bool:
    try:
        profile = json.loads(_profile_path().read_text())
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    syzygy = profile.get("syzygy") if isinstance(profile, dict) else None
    return isinstance(syzygy, dict) and "gui_face" in syzygy and syzygy["gui_face"] is None


def _generation() -> int:
    path = state_path()
    if not path.is_file():
        return 0
    try:
        return int(json.loads(path.read_text()).get(SCHEMA, {}).get("generation", 0))
    except (OSError, json.JSONDecodeError, ValueError, TypeError, AttributeError):
        return 0


def _receipt(primitive: str, *, changed: bool, dry_run: bool = False, ok: bool = True, **fields: Any) -> dict[str, Any]:
    return {
        "ok": ok,
        "primitive": primitive,
        "role": _profile(),
        "changed": changed,
        "dry_run": dry_run,
        "state_generation": fields.pop("state_generation", _generation()),
        "client_reinstall_required": False,
        "first_missing_signal": nullable_signal("none" if ok else fields.pop("first_missing_signal", "agathodaimon-house-ca-refused")),
        **fields,
    }


def _refusal(primitive: str, signal: str, **fields: Any) -> dict[str, Any]:
    return _receipt(primitive, changed=False, ok=False, first_missing_signal=nullable_signal(signal), **fields)


def _merge_inventory(previous: Any, incoming: Any, key: str) -> list[dict[str, Any]]:
    if not isinstance(previous, list) or not isinstance(incoming, list):
        raise ValueError("agathodaimon-state-shape-invalid")
    rows: dict[str, dict[str, Any]] = {}
    for row in [*previous, *incoming]:
        if not isinstance(row, dict) or not isinstance(row.get(key), str) or not row[key]:
            raise ValueError("agathodaimon-state-shape-invalid")
        rows[row[key]] = row
    return list(rows.values())


def _validated_state(transition: dict[str, Any], old: dict[str, Any]) -> dict[str, Any]:
    profile = _profile()
    portals = _merge_inventory(old.get("portals", []), transition.get("portals", []), "fqdn")
    constituents = _merge_inventory(old.get("constituents", []), transition.get("constituents", []), "identity")
    if profile != "homeserver" and (portals or constituents):
        raise ValueError("agathodaimon-state-role-inventory-refused")
    if not isinstance(portals, list) or not isinstance(constituents, list):
        raise ValueError("agathodaimon-state-shape-invalid")
    return {
        **old,
        "profile": profile,
        "root_fingerprint": transition.get("root_fingerprint", old.get("root_fingerprint")),
        "bundle_installed": bool(transition.get("bundle_installed", old.get("bundle_installed", False))),
        "portals": portals if profile == "homeserver" else [],
        "constituents": constituents if profile == "homeserver" else [],
        "generation": int(old.get("generation", 0)) + 1,
    }


def state_commit(transition: dict[str, Any], *, dry_run: bool = False) -> dict[str, Any]:
    if not isinstance(transition, dict):
        raise ValueError("agathodaimon-state-transition-invalid")
    path = state_path()
    existing: dict[str, Any] = {}
    if path.is_file():
        try:
            existing = json.loads(path.read_text())
        except json.JSONDecodeError as error:
            raise ValueError("agathodaimon-state-invalid") from error
    old = existing.get(SCHEMA, {})
    value = _validated_state(transition, old)
    if dry_run:
        return _receipt("state_commit", changed=False, dry_run=True, state_generation=old.get("generation", 0), next_generation=value["generation"], plan=["atomic-state-replace"])
    existing[SCHEMA] = value
    _write_state(existing)
    return _receipt("state_commit", changed=True, state_generation=value["generation"], proof="atomic-state-readback")


def _state_owner() -> tuple[int, int] | None:
    if os.geteuid() != 0:
        return None
    try:
        return pwd.getpwnam("caduceus").pw_uid, grp.getgrnam("caduceus").gr_gid
    except KeyError:
        return None


def _write_state(existing: dict[str, Any]) -> None:
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(existing, indent=2, sort_keys=True) + "\n").encode("utf-8")
    nidus_write.atomic_replace(path, data, 0o640, owner=_state_owner(), prefix=".state.")


def _emit(call) -> int:
    try:
        value = call()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        value = _refusal("error", "agathodaimon-house-ca-refused")
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get("ok") else 1
