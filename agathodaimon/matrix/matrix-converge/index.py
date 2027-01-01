"""Caduceus staff convergence for the HomeServer Matrix floor."""
from __future__ import annotations

import argparse
import json
import os
import pwd
import grp
import shutil
import subprocess
from pathlib import Path
from typing import Sequence

from agathodaimon.lib.reload import FingerprintGate, reload_services
from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.write import atomic_replace
from agathodaimon._nidus.receipt_fields import nullable_signal

FLOOR = ("matrix-synapse-py3", "nginx", "postgresql-client", "logrotate", "openssl", "unbound", "ca-certificates", "curl", "tar", "python3")


def result(argv: list[str], **kwargs: object) -> dict:
    completed = nidus_run(argv, timeout=None)
    return {"argv": argv, "exit": completed.returncode, "stdout": completed.stdout.strip(), "stderr": completed.stderr.strip(), **kwargs}


def require_web_client_floor(roots: Sequence[Path]) -> bool:
    if any((root / "index.html").is_file() and (root / ".artifact-sha256").is_file() for root in roots):
        return True
    raise RuntimeError("matrix-floor-missing:agora-web-client")


def require_floor() -> None:
    missing = [package for package in FLOOR if nidus_run(["dpkg-query", "-W", "-f=${db:Status-Status}", package], timeout=None).stdout.strip() != "installed"]
    if missing:
        raise RuntimeError("matrix-floor-missing:" + ",".join(missing))
    require_web_client_floor((Path("/usr/share/cinny"),))


def atomic_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_replace(path, text.encode("utf-8"), mode)


def reload_if_material_changed(service: str, paths: Sequence[Path], state_root: Path, plan: bool) -> dict:
    receipt = reload_services(
        [service],
        dry_run=plan,
        fingerprint_gates={service: FingerprintGate(paths, state_root / f"matrix-{service}-material.sha256")},
    )
    step = receipt["services"][0]
    if not receipt["ok"]:
        raise RuntimeError(nullable_signal(receipt.get("first_missing_signal")) or "matrix-service-reload-failed")
    return {**step, "reloaded": step["reload_outcome"] == "reloaded"}


def ensure_secret(path: Path) -> bool:
    if path.exists(): return False
    secret = nidus_run(["openssl", "rand", "-hex", "32"], check=True, timeout=None).stdout.strip()
    atomic_text(path, "registration_shared_secret: '" + secret + "'\n", 0o640)
    try:
        identity = pwd.getpwnam("matrix-synapse"); os.chown(path, identity.pw_uid, grp.getgrnam("matrix-synapse").gr_gid)
    except KeyError: pass
    return True


def update_portals(config_url: str) -> dict:
    shown = result(["curl", "-fsS", "-X", "POST", "-H", "Content-Type: application/json", "-d", "{}",
                    config_url + "/api/v1/appliance/household-config/read-the-whole-public-household-config"])
    if shown["exit"] != 0: raise RuntimeError("agathodaimon-config-unreachable")
    try:
        document = json.loads(str(shown["stdout"]))["document"]
        portals = document["tabs"]["portals"]["data"]["portals"]
        visibility = document["tabs"]["portals"]["visibility"]["elements"]
        if not isinstance(portals, list) or not isinstance(visibility, dict): raise ValueError("shape")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        raise RuntimeError("agathodaimon-config-unreachable")

    expected_portal = {"name": "Agora", "url": "https://agora.home.arpa"}
    agora_portals = [item for item in portals if isinstance(item, dict) and item.get("name") == "Agora"]
    drift: list[dict] = []
    if not any(item.get("localURL", item.get("url")) == expected_portal["url"] for item in agora_portals):
        drift.append({"path": "tabs.portals.data.portals", "expected": expected_portal, "actual": agora_portals})
    if visibility.get("Agora") is not True:
        drift.append({"path": "tabs.portals.visibility.elements.Agora", "expected": True, "actual": visibility.get("Agora")})
    return {"portalsConverged": not drift, "portalDrift": drift}


def converge(plan: bool, config_url: str, state_root: Path, check: bool = False) -> dict:
    paths = {"secret": Path("/etc/matrix-synapse/conf.d/90-birth-secrets.yaml"), "nginx": (Path("/etc/nginx/sites-available/matrix.home.arpa"), Path("/etc/nginx/sites-enabled/matrix.home.arpa"), Path("/etc/nginx/sites-available/agora.home.arpa"), Path("/etc/nginx/sites-enabled/agora.home.arpa"), Path("/etc/nginx/conf.d/agathodaimon-matrix-home-arpa.conf"), Path("/etc/nginx/conf.d/agathodaimon-agora-home-arpa.conf"), Path("/etc/nginx/conf.d/agora-chat-redirect.conf")), "unbound": (Path("/etc/unbound/unbound.conf"), Path("/etc/unbound/unbound.conf.d/matrix.conf"))}
    planned = {"floor": list(FLOOR), "secret": str(paths["secret"]), "validate": [["nginx", "-t"], ["unbound-checkconf"]], "config": config_url, "fingerprintState": str(state_root)}
    if plan: return {"ok": True, "planned": True, "changed": None, "plan": planned, "first_missing_signal": None}
    if check:
        try:
            require_floor()
            secret_missing = not paths["secret"].exists()
            nginx = reload_if_material_changed("nginx", paths["nginx"], state_root, True)
            unbound = reload_if_material_changed("unbound", paths["unbound"], state_root, True)
            drifted = secret_missing or bool(nginx["changed"]) or bool(unbound["changed"])
            return {"ok": True, "checked": True, "planned": False, "changed": False,
                    "outcome": "stale" if drifted else "current", "secretMissing": secret_missing,
                    "fingerprints": [nginx, unbound], "first_missing_signal": None}
        except RuntimeError as error:
            return {"ok": False, "checked": True, "planned": False, "changed": False,
                    "first_missing_signal": nullable_signal(str(error))}
    try:
        require_floor()
        secret_created = ensure_secret(paths["secret"])
        validations = [result(argv) for argv in planned["validate"]]
        if any(item["exit"] != 0 for item in validations): raise RuntimeError("matrix-config-validation-failed")
        portals = update_portals(config_url)
        nginx = reload_if_material_changed("nginx", paths["nginx"], state_root, False)
        unbound = reload_if_material_changed("unbound", paths["unbound"], state_root, False)
        return {"ok": True, "planned": False, "changed": secret_created or nginx["changed"] or unbound["changed"], "secretCreated": secret_created, "validations": validations, **portals, "fingerprints": [nginx, unbound], "first_missing_signal": None}
    except RuntimeError as error:
        return {"ok": False, "planned": False, "changed": False, "first_missing_signal": nullable_signal(str(error))}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="agathodaimon-matrix-converge")
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--config-url", default=os.environ.get("CADUCEUS_CONFIG_URL", "http://127.0.0.1:3014"))
    parser.add_argument("--state-root", type=Path, default=Path(os.environ.get("CADUCEUS_MATRIX_STATE_ROOT", "/var/lib/harmonia/state")))
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        if exc.code == 0:
            return 0
        if exc.code != 2:
            raise
        print(json.dumps({"ok": False, "first_missing_signal": "agathodaimon-matrix-matrix-converge-arguments-invalid",
                          "mutation_performed": False}))
        return 2
    value = converge(args.plan, args.config_url.rstrip("/"), args.state_root, args.check)
    print(json.dumps(value, sort_keys=True)); return 0 if value["ok"] else 1

if __name__ == "__main__": raise SystemExit(main())
