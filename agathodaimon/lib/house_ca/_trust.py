"""Platform trust-store installation, verification, and browser projection."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from agathodaimon._nidus import write as nidus_write
from agathodaimon._nidus.run import run as nidus_run

from agathodaimon.lib.house_ca._certificates import (
    _assert_ca_only, _assert_trust_install_ca_only, _bundle_metadata,
)
from agathodaimon.lib.house_ca._core import (
    SCHEMA, _generation, _headless_profile, _profile, _receipt, _root, _run, _validated_state,
    cert_dir, state_commit, state_path,
)
from agathodaimon._nidus.receipt_fields import nullable_signal


def _expected_root_fingerprint() -> str:
    ca = cert_dir() / "ca.pem"
    if ca.is_file():
        return _assert_ca_only(ca)
    path = state_path()
    if path.is_file():
        value = json.loads(path.read_text()).get(SCHEMA, {}).get("root_fingerprint")
        if isinstance(value, str) and value:
            return value
    raise RuntimeError("agathodaimon-house-ca-root-fingerprint-missing")


def _trust_store_layout() -> tuple[bool, Path, Path]:
    """Return rooted platform detection, anchor directory, and system bundle."""
    root = _root()
    arch_anchors = root / "etc/ca-certificates/trust-source/anchors"
    arch = arch_anchors.is_dir()
    override = os.environ.get("CADUCEUS_TRUST_STORE")
    store = Path(override) if override else (
        arch_anchors if arch else root / "usr/local/share/ca-certificates"
    )
    bundle_override = os.environ.get("CADUCEUS_SYSTEM_CA_BUNDLE")
    if bundle_override:
        system_bundle = Path(bundle_override)
    else:
        system_bundle = root / "etc/ssl/certs/ca-certificates.crt"
        arch_extracted = root / "etc/ca-certificates/extracted/tls-ca-bundle.pem"
        if arch and not system_bundle.is_file() and arch_extracted.is_file():
            system_bundle = arch_extracted
    return arch, store, system_bundle


def _browser_bridge(arch: bool) -> tuple[str, Path | None]:
    """Read the NSS module and p11-kit in this body's filesystem."""
    root = _root()
    directories = [root / "usr/lib"] if arch else sorted((root / "usr/lib").glob("*-linux-gnu"))
    for directory in directories:
        module = directory / "libnssckbi.so"
        trust = directory / "pkcs11/p11-kit-trust.so"
        if not trust.is_file():
            continue
        if module.is_symlink():
            link = os.readlink(module)
            destination = root / link.lstrip("/") if link.startswith("/") else module.parent / link
            if destination.resolve() == trust.resolve() and not module.with_name(module.name + ".distrib").exists():
                return "bridged", module
        if module.is_file() and not module.is_symlink():
            return "unbridged", module
        return "unbridged", module
    return "unsupported", None


def _bridge_browser(module: Path) -> tuple[int | None, bool]:
    """Divert only NSS's built-in module, then install the relative bridge."""
    root = _root()
    rooted = root.resolve() != Path("/")
    logical = "/" + str(module.relative_to(root)).lstrip("/") if rooted else str(module)
    executable = shutil.which("dpkg-divert")
    if not executable:
        for directory in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
            candidate = Path(directory) / "dpkg-divert"
            if candidate.is_file() and os.access(candidate, os.X_OK):
                executable = str(candidate)
                break
    if not executable:
        return None, False
    command = [executable]
    if rooted:
        command.extend(["--root", str(root)])
    new_seat = module.with_name("nssckbi.distrib")
    logical_seat = str(Path(logical).with_name(new_seat.name))
    if module.is_symlink():
        moved = False
        try:
            owner = nidus_run(
                [*command, "--listpackage", logical],
                timeout=None,
            )
            if owner.returncode != 0:
                return owner.returncode, False
            old_seat = module.with_name(module.name + ".distrib")
            owned = owner.stdout.strip()
            if owned not in ("", "homeserver-house-trust"):
                return 1, False
            if old_seat.exists() or old_seat.is_symlink():
                if not old_seat.is_file() or old_seat.is_symlink():
                    return 1, False
                if new_seat.is_symlink() or (new_seat.exists() and not new_seat.is_file()):
                    return 1, False
                package = [*command, "--package", "homeserver-house-trust", "--no-rename"]
                if not owned:
                    if new_seat.exists():
                        return 1, False
                else:
                    current = nidus_run([*command, "--truename", logical], timeout=None)
                    if current.returncode != 0:
                        return current.returncode, False
                    if current.stdout.strip() == logical + ".distrib":
                        if new_seat.exists():
                            return 1, False
                        removed = nidus_run([*package, "--remove", logical], timeout=None)
                        if removed.returncode != 0:
                            return removed.returncode, False
                        moved = True
                        owned = ""
                    elif current.stdout.strip() != logical_seat:
                        return 1, False
                if not owned:
                    try:
                        added = nidus_run([*package, "--divert", logical_seat, "--add", logical], timeout=None)
                    except OSError:
                        nidus_run([*package, "--divert", logical + ".distrib", "--add", logical], timeout=None)
                        return 1, moved
                    if added.returncode != 0:
                        nidus_run([*package, "--divert", logical + ".distrib", "--add", logical], timeout=None)
                        return added.returncode, moved
                    moved = True
                if new_seat.exists():
                    old_seat.unlink()
                else:
                    try:
                        nidus_write.rename(old_seat, new_seat)
                    except OSError:
                        removed = nidus_run([*package, "--remove", logical], timeout=None)
                        if removed.returncode == 0:
                            nidus_run([*package, "--divert", logical + ".distrib", "--add", logical], timeout=None)
                        return 1, moved
                moved = True
            elif not owned:
                return 1, False
            trust = module.parent / "pkcs11/p11-kit-trust.so"
            link = os.readlink(module)
            destination = root / link.lstrip("/") if link.startswith("/") else module.parent / link
            if destination.resolve() == trust.resolve():
                return 0, moved
            temporary = module.with_name(f".{module.name}.{os.urandom(16).hex()}.new")
            temporary.symlink_to("pkcs11/p11-kit-trust.so")
            try:
                nidus_write.rename(temporary, module)  # Move a symlink inode, not its target's bytes.
            finally:
                temporary.unlink(missing_ok=True)
            return 0, True
        except OSError:
            return 1, moved
    command.extend(["--package", "homeserver-house-trust", "--divert", logical_seat, "--rename", logical])
    diverted = False
    try:
        result = nidus_run(command, timeout=None)
        if result.returncode != 0:
            return result.returncode, False
        diverted = True
        module.symlink_to("pkcs11/p11-kit-trust.so")
        return 0, True
    except OSError:
        return None, diverted


def _trust_refresh_command(arch: bool, store: Path) -> tuple[str, list[str], str | None]:
    """Resolve a safe refresher, preferring PATH shims for rooted witnesses."""
    root = _root()
    rooted = root.resolve() != Path("/").resolve()
    program = "update-ca-trust" if arch else "update-ca-certificates"
    arguments: list[str] = ["extract"] if arch else ["--fresh"]
    if not arch:
        if rooted:
            arguments.extend(["--sysroot", str(root)])
        default_store = root / "usr/local/share/ca-certificates"
        if rooted or store != default_store:
            arguments.extend(["--localcertsdir", str(store)])

    executable = shutil.which(program)
    if executable:
        resolved = Path(executable).resolve()
        host_tool_dirs = {Path(path).resolve() for path in ("/usr/bin", "/usr/sbin", "/bin", "/sbin")}
        # Arch's updater has no portable sysroot mode.  A rooted run must use
        # the explicitly supplied PATH stand-in, never the host updater.
        if arch and rooted and resolved.parent in host_tool_dirs:
            executable = None
        else:
            executable = str(resolved)
    if not executable and (not (arch and rooted)):
        for directory in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
            candidate = Path(directory) / program
            if candidate.is_file() and os.access(candidate, os.X_OK):
                executable = str(candidate)
                break
    command = [executable or program, *arguments]
    return program, command, executable


def _trust_bundle_readback(system_bundle: Path, anchor: Path) -> bool:
    try:
        anchor_pem = anchor.read_text(encoding="ascii").strip()
        bundle_pem = system_bundle.read_bytes().decode("ascii", errors="replace")
        anchor_digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert(anchor_pem)).digest()
    except (OSError, UnicodeError, ValueError):
        return False

    blocks = re.finditer(
        r"-----BEGIN CERTIFICATE-----(?:(?!-----BEGIN CERTIFICATE-----).)*?-----END CERTIFICATE-----",
        bundle_pem,
        re.DOTALL,
    )
    for block in blocks:
        try:
            der = ssl.PEM_cert_to_DER_cert(block.group())
        except (UnicodeError, ValueError):
            continue
        if hashlib.sha256(der).digest() == anchor_digest:
            return True
    return False


def _trust_file_bytes(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _trust_refusal(signal: str, *, changed: bool = False, **fields: Any) -> dict[str, Any]:
    return _receipt(
        "trust_install", changed=changed, ok=False,
        first_missing_signal=nullable_signal(signal), proof="trust-install-refusal", **fields,
    )


def trust_install(
    bundle: str,
    platform: str = "linux",
    *,
    dry_run: bool = False,
    fingerprint: str | None = None,
    renew_ring: bool = False,
) -> dict[str, Any]:
    """Install a CA-only first-contact bundle into this platform's trust store."""
    metadata = _bundle_metadata(platform)
    source = Path(bundle)
    if not source.is_file():
        return _trust_refusal(
            "agathodaimon-cert-bundle-missing", platform=platform,
            reason="bundle-missing", bundle_installed=False,
        )
    try:
        supplied = _assert_trust_install_ca_only(source, metadata["encoding"])
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        return _trust_refusal(
            str(error) or "agathodaimon-cert-bundle-invalid", platform=platform,
            reason="bundle-invalid", bundle_fingerprint=None, bundle_installed=False,
        )

    # The caller's fingerprint attests to the bundle; it is not authority to
    # replace a root already pinned by this body's ca.pem or durable ledger.
    if fingerprint is not None and fingerprint != supplied:
        return _trust_refusal(
            "agathodaimon-cert-bundle-fingerprint-mismatch", platform=platform,
            reason="caller-fingerprint-mismatch", pin_decision="caller-fingerprint",
            supplied_fingerprint=supplied, caller_fingerprint=fingerprint,
            bundle_installed=False,
        )

    ca = cert_dir() / "ca.pem"
    local_pin: str | None = None
    if ca.is_file():
        try:
            local_pin = _assert_ca_only(ca)
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            return _trust_refusal(
                str(error) or "agathodaimon-house-ca-root-invalid", platform=platform,
                reason="local-root-invalid", pin_decision="local-ca.pem",
                supplied_fingerprint=supplied, bundle_installed=False,
            )

    state = state_path()
    existing: dict[str, Any] = {}
    if state.is_file():
        try:
            loaded = json.loads(state.read_text())
        except (OSError, json.JSONDecodeError) as error:
            return _trust_refusal(
                "agathodaimon-state-invalid", platform=platform,
                reason="ledger-invalid", supplied_fingerprint=supplied,
                bundle_installed=False, detail=str(error),
            )
        if not isinstance(loaded, dict):
            return _trust_refusal(
                "agathodaimon-state-invalid", platform=platform,
                reason="ledger-invalid", supplied_fingerprint=supplied,
                bundle_installed=False,
            )
        existing = loaded
    ledger = existing.get(SCHEMA, {})
    if not isinstance(ledger, dict):
        return _trust_refusal(
            "agathodaimon-state-invalid", platform=platform,
            reason="ledger-invalid", supplied_fingerprint=supplied,
            bundle_installed=False,
        )
    ledger_pin = ledger.get("root_fingerprint")
    if ledger_pin is not None and ledger_pin != "" and not isinstance(ledger_pin, str):
        return _trust_refusal(
            "agathodaimon-state-invalid", platform=platform,
            reason="ledger-invalid", supplied_fingerprint=supplied,
            bundle_installed=False,
        )
    if not ledger_pin:
        ledger_pin = None

    pin_sources = [
        name for name, value in (("local-ca.pem", local_pin), ("state-ledger", ledger_pin))
        if value is not None
    ]
    pin_decision = "+".join(pin_sources) or (
        "caller-fingerprint" if fingerprint is not None else "missing"
    )
    if local_pin is not None and supplied != local_pin:
        return _trust_refusal(
            "agathodaimon-cert-bundle-fingerprint-mismatch", platform=platform,
            reason="local-root-pinned", pin_decision=pin_decision,
            pin_sources=pin_sources, ca_fingerprint=local_pin,
            bundle_fingerprint=supplied, bundle_installed=False,
        )
    if local_pin is None and ledger_pin is None and fingerprint is None:
        return _trust_refusal(
            "agathodaimon-house-ca-root-fingerprint-missing", platform=platform,
            reason="pin-missing", pin_decision="missing", pin_sources=[],
            bundle_fingerprint=supplied, bundle_installed=False,
        )

    ring_changed = ledger_pin is not None and supplied != ledger_pin
    if ring_changed and not renew_ring:
        return _trust_refusal(
            "bundle_refused", platform=platform, reason="ring-changed",
            pin_decision=pin_decision, pin_sources=pin_sources,
            ca_fingerprint=ledger_pin, bundle_fingerprint=supplied,
            bundle_installed=False,
        )

    if local_pin is not None:
        pin_decision = "local-ca.pem" + ("+state-ledger" if ledger_pin else "")
    elif ledger_pin is not None:
        pin_decision = "state-ledger"
    else:
        pin_decision = "caller-fingerprint"
    first_contact = local_pin is None and ledger_pin is None
    reason = "renewed" if ring_changed and renew_ring else (
        "first-contact" if first_contact else "converged"
    )
    root_fingerprint = supplied

    arch, store, system_bundle = _trust_store_layout()
    target = store / "homeserver-house-ca.crt"
    try:
        anchor_fingerprint = _assert_ca_only(target) if target.is_file() else None
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        anchor_fingerprint = None
    anchor_current = anchor_fingerprint == root_fingerprint
    store_current = anchor_current and _trust_bundle_readback(system_bundle, target)
    state_current = (
        ledger_pin == root_fingerprint and ledger.get("bundle_installed") is True
    )
    program, refresh_command, executable = _trust_refresh_command(arch, store)
    refresh_needed = not store_current
    bridge_before, bridge_module = _browser_bridge(arch)
    bridge_enabled = _profile() != "homeserver" and not _headless_profile()
    already_current = state_current and anchor_current and store_current and not ring_changed and (not bridge_enabled or bridge_before == "bridged")
    if already_current:
        reason = "already-current"

    if dry_run:
        return _receipt(
            "trust_install", changed=False, dry_run=True, platform=platform,
            ca_fingerprint=root_fingerprint, bundle_fingerprint=supplied,
            bundle_installed=store_current, reason=reason,
            pin_decision=pin_decision, pin_sources=pin_sources,
            anchor_path=str(target), system_bundle=str(system_bundle),
            refresh_program=program, refresh_command=refresh_command,
            refresh_available=executable is not None,
            would_write_anchor=not anchor_current,
            would_refresh=refresh_needed,
            would_commit_state=not state_current,
            would_bridge=bridge_enabled and bridge_before == "unbridged" and not arch,
            plan=["validate-ca-only-bundle", "resolve-root-pin", "install-platform-anchor", "refresh-system-trust", "verify-system-bundle", "record-root-state", "bridge-browser-trust"],
            proof="trust-install-plan-only",
        )

    try:
        # Validate the prospective state transition before changing the anchor.
        _validated_state(
            {"root_fingerprint": root_fingerprint, "bundle_installed": True},
            ledger,
        )
    except (ValueError, TypeError, RuntimeError) as error:
        return _trust_refusal(
            str(error) or "agathodaimon-state-invalid", platform=platform,
            reason="ledger-transition-refused", pin_decision=pin_decision,
            pin_sources=pin_sources, ca_fingerprint=root_fingerprint,
            bundle_installed=False,
        )

    if refresh_needed and executable is None:
        return _trust_refusal(
            "agathodaimon-cert-trust-store-refresh-failed", platform=platform,
            reason=reason, pin_decision=pin_decision, pin_sources=pin_sources,
            ca_fingerprint=root_fingerprint, bundle_installed=False,
            anchor_path=str(target), system_bundle=str(system_bundle),
            store_refresh={"program": program, "exit": None, "command": refresh_command, "error": "program-not-found"},
        )

    anchor_changed = False
    if not anchor_current:
        store_existed = store.exists()
        try:
            store.mkdir(parents=True, exist_ok=True)
            anchor_changed = not store_existed
            with tempfile.NamedTemporaryFile(dir=store, prefix=".homeserver-house-ca.", suffix=".new", delete=False) as stream:
                temporary = Path(stream.name)
            try:
                if metadata["encoding"] == "der":
                    _run(["openssl", "x509", "-inform", "DER", "-in", str(source), "-out", str(temporary)])
                else:
                    shutil.copyfile(source, temporary)
                temporary.chmod(0o644)
                if _assert_ca_only(temporary) != root_fingerprint:
                    raise RuntimeError("agathodaimon-cert-bundle-fingerprint-mismatch")
                nidus_write.atomic_replace(target, temporary.read_bytes(), 0o644)
                anchor_changed = True
            finally:
                temporary.unlink(missing_ok=True)
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            return _trust_refusal(
                str(error) or "agathodaimon-cert-trust-store-write-failed",
                changed=anchor_changed or (not store_existed and store.exists()), platform=platform, reason=reason,
                pin_decision=pin_decision, pin_sources=pin_sources,
                ca_fingerprint=root_fingerprint, bundle_installed=False,
                anchor_path=str(target), system_bundle=str(system_bundle),
            )

    store_refresh: dict[str, Any] = {
        "program": program, "exit": None, "command": refresh_command,
        "attempted": False,
    }
    system_before = _trust_file_bytes(system_bundle)
    if refresh_needed:
        store_refresh["attempted"] = True
        try:
            refreshed = nidus_run(
                refresh_command, timeout=None,
            )
            store_refresh["exit"] = refreshed.returncode
        except OSError as error:
            store_refresh["error"] = str(error)
        system_bundle = _trust_store_layout()[2]
        system_after = _trust_file_bytes(system_bundle)
        changed = anchor_changed or system_before != system_after
        if store_refresh["exit"] != 0:
            return _trust_refusal(
                "agathodaimon-cert-trust-store-refresh-failed", changed=changed,
                platform=platform, reason=reason, pin_decision=pin_decision,
                pin_sources=pin_sources, ca_fingerprint=root_fingerprint,
                bundle_installed=False, anchor_path=str(target),
                system_bundle=str(system_bundle), store_refresh=store_refresh,
            )
    else:
        system_after = system_before

    try:
        installed_fingerprint = _assert_ca_only(target) if target.is_file() else None
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        installed_fingerprint = None
    verified = (
        installed_fingerprint == root_fingerprint
        and _trust_bundle_readback(system_bundle, target)
    )
    if not verified:
        return _trust_refusal(
            "agathodaimon-cert-trust-store-readback-failed",
            changed=anchor_changed or system_before != system_after,
            platform=platform, reason=reason, pin_decision=pin_decision,
            pin_sources=pin_sources, ca_fingerprint=root_fingerprint,
            bundle_installed=False, anchor_path=str(target),
            system_bundle=str(system_bundle), store_refresh=store_refresh,
        )

    committed: dict[str, Any] | None = None
    if not state_current:
        try:
            committed = state_commit(
                {"root_fingerprint": root_fingerprint, "bundle_installed": True}
            )
        except (OSError, ValueError, RuntimeError, TypeError) as error:
            return _trust_refusal(
                str(error) or "agathodaimon-state-commit-failed",
                changed=anchor_changed or system_before != system_after,
                platform=platform, reason=reason, pin_decision=pin_decision,
                pin_sources=pin_sources, ca_fingerprint=root_fingerprint,
                bundle_installed=True, anchor_path=str(target),
                system_bundle=str(system_bundle), store_refresh=store_refresh,
            )

    changed = anchor_changed or system_before != system_after or committed is not None
    bridge = {"state_before": bridge_before, "attempted": False, "exit": None}
    if bridge_enabled:
        if bridge_before == "unsupported":
            return _trust_refusal(
                "agathodaimon-cert-browser-bridge-unsupported", changed=changed,
                platform=platform, reason=reason, ca_fingerprint=root_fingerprint,
                bundle_fingerprint=supplied, bundle_installed=True,
                browser_trust="unsupported", bridge=bridge, state_commit=committed,
            )
        if bridge_before == "unbridged":
            bridge["attempted"] = not arch and bridge_module is not None
            if not arch and bridge_module is not None:
                bridge["exit"], bridge_changed = _bridge_browser(bridge_module)
                changed = changed or bridge_changed
            if bridge["exit"] != 0 or _browser_bridge(arch)[0] != "bridged":
                return _trust_refusal(
                    "agathodaimon-cert-browser-bridge-failed", changed=changed,
                    platform=platform, reason=reason, ca_fingerprint=root_fingerprint,
                    bundle_fingerprint=supplied, bundle_installed=True,
                    browser_trust=False, bridge=bridge, state_commit=committed,
                )
    return _receipt(
        "trust_install", changed=changed, platform=platform,
        ca_fingerprint=root_fingerprint, bundle_fingerprint=supplied,
        bundle_installed=True, reason=reason, pin_decision=pin_decision,
        pin_sources=pin_sources, anchor_path=str(target),
        system_bundle=str(system_bundle), store_refresh=store_refresh,
        state_generation=(committed["state_generation"] if committed else _generation()),
        state_commit=committed, browser_trust=True if bridge_enabled else None,
        bridge=bridge, proof="anchor-and-system-bundle-readback",
    )
