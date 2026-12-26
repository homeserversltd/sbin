"""Atomic Caduceus ownership of the Harmonia module disable list.

This actuator is deliberately the narrow live writer for
the appliance config. It parses the document for validity, changes
only ``harmonia.disabled_modules``, and splices that member into the original
JSON bytes so every unrelated field remains byte-for-byte intact.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from agathodaimon import _envelope
from agathodaimon._nidus.json_splice import insert_member as _insert_member
from agathodaimon.lib.harmonia_band._module_toggle import (
    ToggleError, load as _load, object_members as _object_members,
)
from agathodaimon._nidus.lock import household_config_held
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.write import atomic_replace

MODULE_ID = re.compile(r"^[a-z][a-z0-9-]{0,63}$")


def config_path() -> Path:
    return appliance_runtime_path("config")


def _dedupe(modules: list[str]) -> list[str]:
    seen: set[str] = set()
    return [item for item in modules if not (item in seen or seen.add(item))]


def _render_disabled(modules: list[str]) -> str:
    return json.dumps(modules, indent=2, ensure_ascii=False)


def _updated_bytes(raw: str, module: str, state: str) -> tuple[str, list[str]]:
    document = _load(raw)
    harmonia = document.get("harmonia")
    if harmonia is not None and not isinstance(harmonia, dict):
        raise ToggleError("agathodaimon-harmonia-module-toggle-harmonia-not-object")
    if state == "off" and harmonia is not None:
        safe_modules = harmonia.get("safe_modules", [])
        if isinstance(safe_modules, list) and module in safe_modules:
            raise ToggleError("caduceus-module-locked-by-safe-mode")
    previous = [] if harmonia is None else harmonia.get("disabled_modules", [])
    if not isinstance(previous, list) or any(not isinstance(item, str) for item in previous):
        raise ToggleError("agathodaimon-harmonia-module-toggle-disabled-modules-invalid")
    disabled = _dedupe(previous)
    if state == "off":
        disabled = _dedupe(disabled + [module])
    else:
        disabled = [item for item in disabled if item != module]

    root_start, root_end, root_members = _object_members(raw)
    rendered_disabled = _render_disabled(disabled)
    if "harmonia" not in root_members:
        rendered_harmonia = json.dumps({"disabled_modules": disabled}, indent=2, ensure_ascii=False)
        return _insert_member(raw, root_start, root_end, "harmonia", rendered_harmonia), disabled

    harmonia_start, harmonia_end = root_members["harmonia"]
    nested_start, nested_end, nested_members = _object_members(raw, harmonia_start)
    if harmonia_end != nested_end + 1:
        raise ToggleError("agathodaimon-harmonia-module-toggle-harmonia-not-object")
    if "disabled_modules" in nested_members:
        value_start, value_end = nested_members["disabled_modules"]
        return raw[:value_start] + rendered_disabled + raw[value_end:], disabled
    return _insert_member(raw, nested_start, nested_end, "disabled_modules", rendered_disabled), disabled


def _atomic_write(path: Path, payload: bytes, mode: int, uid: int, gid: int, prefix: str) -> None:
    owner = (uid, gid) if os.geteuid() == 0 else None
    atomic_replace(path, payload, mode, owner, prefix=prefix, fsync_dir=True)


def _receipt(module: str | None, state: str, disabled: list[str], *, ok: bool = True, signal: str = "none") -> dict[str, Any]:
    return {
        "module": module,
        "state": state,
        "disabled_modules": disabled,
        "ok": ok,
        "firstMissingSignal": signal,
    }


def list_disabled() -> dict[str, Any]:
    path = config_path()
    if not path.is_file():
        return _receipt(None, "list", [], ok=False, signal="agathodaimon-harmonia-module-toggle-config-missing")
    try:
        document = _load(path.read_text(encoding="utf-8"))
        harmonia = document.get("harmonia", {})
        if not isinstance(harmonia, dict):
            raise ToggleError("agathodaimon-harmonia-module-toggle-harmonia-not-object")
        disabled = harmonia.get("disabled_modules", [])
        if not isinstance(disabled, list) or any(not isinstance(item, str) for item in disabled):
            raise ToggleError("agathodaimon-harmonia-module-toggle-disabled-modules-invalid")
        return _receipt(None, "list", _dedupe(disabled))
    except (OSError, ToggleError) as exc:
        return _receipt(None, "list", [], ok=False, signal=str(exc))


def toggle(module: str, state: str) -> dict[str, Any]:
    if not MODULE_ID.fullmatch(module):
        return _receipt(module, state, [], ok=False, signal="agathodaimon-harmonia-module-toggle-module-invalid")
    path = config_path()
    if not path.is_file():
        return _receipt(module, state, [], ok=False, signal="agathodaimon-harmonia-module-toggle-config-missing")
    try:
        with household_config_held():
            original = path.read_bytes()
            raw = original.decode("utf-8")
            updated, disabled = _updated_bytes(raw, module, state)
            if updated == raw:
                return _receipt(module, state, disabled)
            metadata = path.stat()
            _atomic_write(path, updated.encode("utf-8"), stat.S_IMODE(metadata.st_mode), metadata.st_uid, metadata.st_gid, ".config.")
            return _receipt(module, state, disabled)
    except (OSError, UnicodeDecodeError, ToggleError) as exc:
        return _receipt(module, state, [], ok=False, signal=str(exc))


def main(argv=None):
    try:
        payload = _envelope.read_fields("id", "state").payload
    except _envelope.EnvelopeError:
        payload = {}
    module, state = payload.get("id"), payload.get("state")
    if (not isinstance(module, str) or not isinstance(state, str) or module == "list"
            or module.startswith("-") or state not in ("on", "off")):
        print(json.dumps({"ok": False, "firstMissingSignal": "agathodaimon-update-module-toggle-arguments-invalid",
                          "mutationPerformed": False}))
        return 2
    value = toggle(module, state)
    print(json.dumps(value, sort_keys=True))
    return 0 if value["ok"] else 1



if __name__ == "__main__":
    raise SystemExit(main())
