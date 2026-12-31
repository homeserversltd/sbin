"""Derive the restart inventory and schedule restarts of its exact names."""
from __future__ import annotations

import json
from pathlib import Path
import pwd
import re
import subprocess

from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.privilege import account_switch_prefix
from agathodaimon._nidus.run import run
from agathodaimon._nidus.unit import systemctl
from agathodaimon.lib.xenos_register import REGISTER_PATH


# Guard the literal systemctl operand, not the register's admission rules.
_LITERAL_GUEST_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
_DELAY_SECONDS = 2
_TIMER = ("systemd-run", "--no-block", f"--on-active={_DELAY_SECONDS}")
_SYSTEMCTL = "/usr/bin/systemctl"


def _gui_face(path: Path) -> str | None:
    try:
        config = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None
    syzygy = config.get("syzygy") if isinstance(config, dict) else None
    face = syzygy.get("gui_face") if isinstance(syzygy, dict) else None
    return face if isinstance(face, str) else None


def _row(name: str, label: str, kind: str) -> dict[str, str]:
    return {"name": name, "label": label, "unit": f"{name}.service", "kind": kind}


def list_restartable() -> tuple[list[dict[str, str]], str]:
    config_path = appliance_runtime_path("config")
    rows: list[dict[str, str]] = []
    face = _gui_face(config_path)
    face_name = (face or "").lower()
    if face is not None and face_name in {"coronatio", "noesis"}:
        rows.append(_row(face_name, face, "face"))
    if face_name == "noesis":
        rows.append({
            "name": "hermes", "label": "Hermes",
            "unit": "hermes-gateway.service", "kind": "assistant",
        })

    # The Xenia register is a sibling of config on the body and in scratch.
    try:
        register = json.loads(config_path.with_name(REGISTER_PATH.name).read_bytes())
    except FileNotFoundError:
        return rows, "none"
    except (OSError, ValueError, RecursionError):
        return rows, "appliance-restart-register-unreadable"
    xenoi = register.get("xenoi") if isinstance(register, dict) else None
    if not isinstance(xenoi, dict):
        return rows, "appliance-restart-register-unreadable"

    for name, entry in xenoi.items():
        if name == "caduceus" or _LITERAL_GUEST_ID.fullmatch(name) is None:
            continue
        display = entry.get("display") if isinstance(entry, dict) else None
        label = display if isinstance(display, str) and display else name
        row = _row(name, label, "guest")
        if face_name == "noesis" and name == "hermes":
            # Keep this guest selectable without shadowing the assistant.
            row["name"] = "xenia:hermes"
        rows.append(row)
    return rows, "none"


def _schedule_hermes(unit: str) -> subprocess.CompletedProcess[str]:
    account = pwd.getpwnam("hermes")
    # The system timer runs as root regardless of the scheduling caller's UID.
    user_systemctl = [
        *account_switch_prefix(account), "/usr/bin/env",
        f"XDG_RUNTIME_DIR=/run/user/{account.pw_uid}", _SYSTEMCTL,
    ]
    dashboard = " ".join([*user_systemctl, "--user", "try-restart", "hermes-dashboard.service"])
    # Check dashboard activity in systemd at execution time. An absent dashboard
    # must not fail the transient service that restarted the gateway.
    return systemctl(
        "--user", "restart", unit,
        runner=lambda argv: run([
            *_TIMER, "--service-type=oneshot", f"--property=ExecStartPost=-{dashboard}",
            *user_systemctl, *argv[1:],
        ]),
    )


def schedule_restart(name: object) -> dict:
    rows, _ = list_restartable()
    row = next((row for row in rows if row["name"] == name), None)
    if row is None:
        return {"ok": False, "first_missing_signal": "appliance-restart-not-listed"}
    unit = row["unit"]
    try:
        if row["kind"] == "assistant":
            scheduled = _schedule_hermes(unit)
        else:
            # The scheduled root command keeps its fixed executable.
            scheduled = systemctl(
                "restart", unit,
                runner=lambda argv: run([*_TIMER, _SYSTEMCTL, *argv[1:]]),
            )
    except (KeyError, OSError, subprocess.SubprocessError, UnicodeError):
        return {"ok": False, "first_missing_signal": "appliance-restart-schedule-failed"}
    ok = scheduled.returncode == 0
    receipt = {
        "ok": ok,
        "first_missing_signal": None if ok else "appliance-restart-schedule-failed",
        "output": (scheduled.stdout or scheduled.stderr).strip(),
    }
    if ok:
        receipt.update(unit=unit, delayedSeconds=_DELAY_SECONDS)
    return receipt
