"""Observe the appliance login plan without changing its state."""
import json
import os
import re

from agathodaimon import _envelope, carapace
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon.lib.vault_policy import decode_mountinfo, read_policy


_PLANS = {
    "homeserver": (None, {"mode": "tmux-default", "name": "default"}),
    "homesi": ("HomeSuperintelligence — your household assistant", {"mode": "tmux-hermes", "name": None}),
    "hometv": (None, {"mode": "plain", "name": None}),
    "homeconsole": ("HomeConsole — Arch Gaming Console appliance", {"mode": "plain", "name": None}),
    "specula": (None, {"mode": "plain", "name": None}),
}


def _profile():
    try:
        with appliance_runtime_path("profile").open(encoding="utf-8") as source:
            value = json.load(source)
        if not isinstance(value, dict):
            return "specula"
        kernel = value.get("kernel")
        if isinstance(kernel, dict) and kernel.get("engine_component") == "harmonia-monad":
            return "specula"
        profile = carapace.normalize_profile(value.get("profile"))
        return profile if isinstance(profile, str) and profile in _PLANS else "specula"
    except (OSError, UnicodeError, ValueError):
        return "specula"


def _nested(value, *keys):
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _vault():
    result = {"present": False, "mounted": False, "auto_decrypt_enabled": False,
              "unlock_required": False, "readable": False}
    try:
        with appliance_runtime_path("config").open(encoding="utf-8") as source:
            config = json.load(source)
        if not isinstance(config, dict):
            return result
        top = _nested(config, "mounts", "vault")
        global_vault = _nested(config, "global", "mounts", "vault")
        vault = top if top is not None else global_vault
        if vault is None:
            result["readable"] = True
            return result
        if not isinstance(vault, dict):
            return result
        mapper = vault.get("mapper")
        mountpoint = next((vault[k] for k in ("mountPoint", "mountpoint", "mount_point")
                           if isinstance(vault.get(k), str)), None)
        device = vault.get("device", vault.get("source"))
        if (not isinstance(mapper, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", mapper)
                or mapper in (".", "..") or not isinstance(device, str) or not device
                or not isinstance(mountpoint, str) or not mountpoint.startswith("/")
                or any(part in (".", "..") for part in mountpoint.split("/"))):
            return result
        result["present"] = True
        root = runtime_root()
        physical_mount = root / mountpoint.lstrip("/")
        mapper_path = root / "dev" / "mapper" / mapper
        try:
            mapper_path.stat()
        except FileNotFoundError:
            mounted = False
        else:
            mountinfo = root / "proc" / "self" / "mountinfo"
            with mountinfo.open(encoding="utf-8") as source:
                mounted = any(
                    len(fields := line.partition(" - ")[0].split()) >= 5
                    and decode_mountinfo(fields[4]) == str(physical_mount)
                    for line in source
                )
        result["mounted"] = mounted
        auto = _nested(global_vault, "auto_unlock")
        if not isinstance(auto, bool):
            auto = _nested(top, "auto_unlock")
        if not isinstance(auto, bool):
            if not mounted:
                return result
            fd = os.open(physical_mount, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                policy = read_policy(fd)
            finally:
                os.close(fd)
            if policy is None:
                return result
            auto = policy[0]["unlock"] == "crypttab_keyfile"
        result.update(auto_decrypt_enabled=auto, readable=True,
                      unlock_required=not mounted and not auto)
    except (OSError, UnicodeError, ValueError, TypeError):
        pass
    return result


def main(argv=None):
    try:
        request = _envelope.read_fields()
    except _envelope.EnvelopeError:
        receipt = {"ok": False, "first_missing_signal": "shell-login-request-invalid"}
    else:
        profile = _profile()
        banner, session = _PLANS[profile]
        observed = {"profile": profile, "vault": _vault(), "banner": banner, "session": session}
        receipt = _envelope.attach({"ok": True, **observed, "observed": observed,
                                    "first_missing_signal": None}, request)
    print(json.dumps(receipt, ensure_ascii=False, separators=(",", ":")))
    return 0 if receipt["ok"] else 1
