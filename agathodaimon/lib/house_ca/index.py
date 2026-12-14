"""Privileged Hestia Anchor household certificate primitives.

The nine public primitives are deliberately independently callable.  This module
is the sole Python writer of its disposable-root certificate, proxy and state
surfaces; ``state_commit`` is the sole durable-state writer.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

from agathodaimon._nidus import unit, write as nidus_write
from agathodaimon._nidus.lock import LockUnavailable, held_dir
from agathodaimon._nidus.path import appliance_runtime_path, runtime_root
from agathodaimon._nidus.refusal import Refusal
from agathodaimon._nidus.run import run as nidus_run

SCHEMA = "caduceus.household.tls.v1"
PLATFORMS = {"windows", "android", "chromeos", "linux", "macos"}
CSR_MAX_BYTES = 64 * 1024
BUNDLE_METADATA = {
    platform: {
        "filename": f"homeserver-house-ca-{platform}{'.cer' if platform == 'windows' else '.crt'}",
        "mime_type": "application/x-x509-ca-cert",
        "encoding": "der" if platform == "windows" else "pem",
    }
    for platform in PLATFORMS
}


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


def _csr_identity() -> tuple[str, list[str]]:
    """Read this body's CSR claim from its appliance declaration."""
    profile: dict[str, Any] = {}
    path = _profile_path()
    if path.is_file():
        try:
            value = json.loads(path.read_text())
            if isinstance(value, dict):
                profile = value
        except (OSError, json.JSONDecodeError):
            pass

    identity = next(
        (
            value.strip()
            for key in ("fqdn", "hostname")
            if isinstance(value := profile.get(key), str) and value.strip()
        ),
        "",
    )
    if not identity:
        hostname = _path("CADUCEUS_HOSTNAME_PATH", "/etc/hostname")
        if hostname.is_file():
            identity = hostname.read_text().strip()
    if not identity:
        identity = socket.getfqdn().strip()

    ip = next(
        (
            value.strip()
            for key in ("ip", "ip_address", "lan_ip")
            if isinstance(value := profile.get(key), str) and value.strip()
        ),
        "",
    )
    return identity, [ip] if ip else []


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
        "firstMissingSignal": "none" if ok else fields.pop("firstMissingSignal", "agathodaimon-house-ca-refused"),
        **fields,
    }


def _refusal(primitive: str, signal: str, **fields: Any) -> dict[str, Any]:
    return _receipt(primitive, changed=False, ok=False, firstMissingSignal=signal, **fields)


def _root_valid(ca: Path, key: Path) -> bool:
    try:
        _run(["openssl", "x509", "-in", str(ca), "-noout"])
        _run(["openssl", "pkey", "-in", str(key), "-noout"])
        ca_pub = _run(["openssl", "x509", "-in", str(ca), "-pubkey", "-noout"]).stdout
        key_pub = _run(["openssl", "pkey", "-in", str(key), "-pubout"]).stdout
        basic = _run(["openssl", "x509", "-in", str(ca), "-noout", "-text"]).stdout
        return ca_pub == key_pub and "CA:TRUE" in basic
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False


def _make_root(directory: Path, ca: Path, key: Path) -> None:
    with tempfile.NamedTemporaryFile("w", dir=directory, delete=False) as stream:
        stream.write("[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\nO=HomeServer\nCN=HomeServer House CA\n[ca]\nbasicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
        config = Path(stream.name)
    temporary_key = directory / ".ca.key.pem.new"
    temporary_ca = directory / ".ca.pem.new"
    try:
        _run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", str(temporary_key), "-out", str(temporary_ca), "-days", "3650", "-sha256", "-config", str(config)])
        temporary_key.chmod(0o600)
        temporary_ca.chmod(0o644)
        nidus_write.atomic_replace(key, temporary_key.read_bytes(), 0o600)
        nidus_write.atomic_replace(ca, temporary_ca.read_bytes(), 0o644)
    finally:
        config.unlink(missing_ok=True)
        temporary_key.unlink(missing_ok=True)
        temporary_ca.unlink(missing_ok=True)


def ensure_root(*, dry_run: bool = False, renewal_authority: str | None = None) -> dict[str, Any]:
    """Converge a valid stable root; replacement needs explicit renewal authority."""
    directory = cert_dir()
    ca = directory / "ca.pem"
    key = directory / "ca.key.pem"
    exists = ca.exists() or key.exists()
    valid = ca.is_file() and key.is_file() and _root_valid(ca, key)
    if not valid and exists and not renewal_authority:
        raise RuntimeError("agathodaimon-house-ca-ring-replacement-refused")
    if not valid and dry_run:
        plan = ["renew-house-root"] if exists else ["create-house-root"]
        return _receipt("ensure_root", changed=False, dry_run=True, renewal_authority=bool(renewal_authority), plan=plan)
    if not valid:
        directory.mkdir(parents=True, exist_ok=True)
        _make_root(directory, ca, key)
    fingerprint = _assert_ca_only(ca)
    changed = not valid
    if not dry_run:
        for platform in sorted(PLATFORMS):
            bundle = _bundle_path(platform)
            try:
                current = _assert_ca_only(bundle, _bundle_metadata(platform)["encoding"])
            except (FileNotFoundError, ValueError, RuntimeError, subprocess.CalledProcessError):
                current = None
            if current != fingerprint:
                _export_bundle_file(ca, platform)
                changed = True
    if valid:
        return _receipt("ensure_root", changed=changed, dry_run=dry_run, ca_fingerprint=fingerprint, ca_not_after=_not_after(ca), proof="existing-valid-ring")
    return _receipt("ensure_root", changed=changed, renewed=exists, ca_fingerprint=fingerprint, ca_not_after=_not_after(ca), proof="root-readback")


def _cert_dir_leaves(directory: Path) -> dict[str, tuple[list[str], list[str]]]:
    """Discover paired standing portal leaves and retain their DNS/IP SANs."""
    leaves = {}
    for path in sorted(directory.glob("*.home.arpa.pem")):
        identity = path.name.removesuffix(".pem").lower()
        key = directory / f"{identity}.key.pem"
        if (path.name.startswith(".") or path.name in {"ca.pem", "home.arpa.pem"}
                or path.name.endswith(".key.pem") or path.is_symlink() or not path.is_file()
                or not identity.endswith(".home.arpa") or _leaf_stem(identity) != identity
                or path.name != f"{identity}.pem" or key.is_symlink() or not key.is_file()):
            continue
        try:
            extension = _run(["openssl", "x509", "-in", str(path), "-noout", "-ext", "subjectAltName"]).stdout
            lines = extension.splitlines()
            found_dns, found_ips = [], []
            if lines:
                if len(lines) < 2 or not lines[0].startswith("X509v3 Subject Alternative Name:"):
                    continue
                for item in " ".join(lines[1:]).split(","):
                    item = item.strip()
                    if item.startswith("DNS:") and item[4:]:
                        found_dns.append(item[4:])
                    elif item.startswith("IP Address:"):
                        found_ips.append(str(ipaddress.ip_address(item[11:])))
                    else:
                        raise ValueError("agathodaimon-cert-san-invalid")
            aliases, ips = _split_sans([*(d for d in found_dns if d.lower() != identity), *found_ips])
            if len(ips) != len(set(found_ips)):
                continue
            names, identity_ips = _split_sans([identity])
            if names != [identity] or identity_ips:
                continue
            leaves[identity] = (aliases, ips)
        except (OSError, ValueError, UnicodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            continue
    return leaves


def _rotation_portals() -> dict[str, tuple[list[str], list[str]]]:
    path = state_path()
    ledger = json.loads(path.read_text()).get(SCHEMA, {}) if path.is_file() else {}
    portals = _validated_state({}, ledger)["portals"]
    tailnet_name = _tailnet_name() if any(row.get("tailnet_port") is not None for row in portals) else None
    leaves = {}
    for row in portals:
        identity = row["fqdn"]
        aliases, lan_ip = row.get("aliases", []), row.get("lan_ip")
        if not isinstance(aliases, list) or not isinstance(lan_ip, str):
            raise ValueError("agathodaimon-state-shape-invalid")
        names, ips = _split_sans([identity, *aliases])
        if ips or not names or names[0] != identity or (identity != "home.arpa" and not identity.endswith(".home.arpa")):
            raise ValueError("agathodaimon-constituent-portal-invalid")
        san_aliases = names[1:]
        if row.get("tailnet_port") is not None and tailnet_name:
            san_aliases.append(tailnet_name)
        leaves[identity] = (san_aliases, [str(ipaddress.ip_address(lan_ip))])
    for identity, sans in _cert_dir_leaves(cert_dir()).items():
        leaves.setdefault(identity, sans)
    return leaves


@contextlib.contextmanager
def _rotation_backup(ca: Path, key: Path, affected: Sequence[Path]):
    """Keep the old ring recoverable until its leaves, bundles and ledger agree."""
    preimages = {}
    for path in (ca, key, *affected):
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            preimages[path] = {"candidate": None}
        else:
            if not stat.S_ISREG(mode):
                raise ValueError("agathodaimon-house-ca-rotation-target-invalid")
            preimages[path] = {"candidate": path.read_bytes(), "mode": stat.S_IMODE(mode)}
    backups = {path: path.with_name(f".{path.name}.previous") for path in (ca, key)}
    nidus_write.write([{"path": backup, **preimages[path]} for path, backup in backups.items()])

    def clear_backups() -> None:
        for backup in backups.values():
            backup.unlink(missing_ok=True)

    try:
        yield
    except Exception:
        nidus_write.write([{"path": path, **image} for path, image in preimages.items()])
        # If restoration raises, retain the root backups for recovery.
        clear_backups()
        raise
    clear_backups()


def rotate_ca(understood: bool) -> dict[str, Any]:
    """Rotate the household root and all of its published leaves and bundles."""
    if not understood:
        return _refusal("rotate_ca", "agathodaimon-house-ca-rotate-confirmation-required", message="Pass --i-understand-clients-reinstall to rotate the house CA.")
    live_root = os.environ.get("CADUCEUS_ROOT", "/") == "/" and runtime_root() == Path("/")
    portals = _rotation_portals()
    platforms = sorted(PLATFORMS)
    directory = cert_dir()
    directory.mkdir(parents=True, exist_ok=True)
    ca, key = directory / "ca.pem", directory / "ca.key.pem"
    before = _fingerprint(ca) if ca.is_file() else None
    affected = [directory / "ca.srl", *(_bundle_path(platform) for platform in platforms)]
    for name in dict.fromkeys(("home.arpa", *portals)):
        stem = _leaf_stem(name)
        affected.extend((directory / f"{stem}.pem", directory / f"{stem}.key.pem"))

    with _rotation_backup(ca, key, affected):
        _make_root(directory, ca, key)
        # home.arpa can itself be an admitted portal; issue its complete SANs once.
        primary = portals.get("home.arpa")
        leaf = issue_leaf("home.arpa", *primary, exact=True) if primary is not None else issue_leaf()
        for identity, (aliases, ips) in portals.items():
            if identity != "home.arpa":
                issue_leaf(identity, aliases, ips, exact=True)
        for platform in platforms:
            bundle_export(platform, dry_run=False)
        fingerprint, not_after = leaf["ca_fingerprint"], _not_after(ca)
        days_remaining = _days_remaining(_expiry_time(not_after))
        # state_commit merges the transition into the existing row.
        committed = state_commit({"root_fingerprint": fingerprint})

    fields: dict[str, Any] = dict(
        ca_fingerprint_before=before, ca_fingerprint=fingerprint, ca_not_after=not_after,
        ca_days_remaining=days_remaining, leaf_fingerprint=leaf["leaf_fingerprint"],
        portals_reissued=list(portals), bundles_exported=platforms, nginx_reloaded=False,
        state_generation=committed["state_generation"], client_reinstall_required=True,
        proof="root-and-leaf-readback",
    )
    try:
        if live_root and unit.systemctl("is-active", "--quiet", "nginx", timeout=30).returncode == 0:
            _run(["nginx", "-t"], timeout=30)
            _reload_nginx()
            fields["nginx_reloaded"] = True
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        # The ring is committed even when nginx cannot activate it.
        signal = "agathodaimon-house-ca-timeout" if isinstance(error, subprocess.TimeoutExpired) else "agathodaimon-house-ca-refused"
        return _receipt("rotate_ca", changed=True, ok=False, firstMissingSignal=signal, **fields)
    return _receipt("rotate_ca", changed=True, **fields)


def _split_sans(values: Sequence[str]) -> tuple[list[str], list[str]]:
    dns, ips = [], []
    for value in values:
        value = value.strip()
        if not value:
            continue
        try:
            ips.append(str(ipaddress.ip_address(value)))
        except ValueError:
            if any(char not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-*._" for char in value):
                raise ValueError("agathodaimon-cert-san-invalid")
            dns.append(value.lower())
    return list(dict.fromkeys(dns)), list(dict.fromkeys(ips))


def _bundle_fingerprint_if_present() -> str | None:
    bundle = _bundle_path("linux")
    if not bundle.is_file():
        return None
    return _fingerprint(bundle)


def _standing_leaf(leaf: Path, key: Path, ca: Path, dns: list[str], ips: list[str], *, exact: bool) -> list[str] | None:
    """Read and validate a leaf without changing any certificate material."""
    try:
        if not leaf.is_file() or not key.is_file():
            return None
        _run(["openssl", "verify", "-CAfile", str(ca), str(leaf)])
        _run(["openssl", "x509", "-in", str(leaf), "-noout", "-checkend", "2592000"])
        leaf_pub = _run(["openssl", "x509", "-in", str(leaf), "-pubkey", "-noout"]).stdout
        key_pub = _run(["openssl", "pkey", "-in", str(key), "-pubout"]).stdout
        if not leaf_pub or leaf_pub != key_pub:
            return None
        extension = _run(["openssl", "x509", "-in", str(leaf), "-noout", "-ext", "subjectAltName"]).stdout
        lines = extension.splitlines()
        if len(lines) < 2 or not lines[0].startswith("X509v3 Subject Alternative Name:"):
            return None
        found_dns, found_ips = [], []
        for item in " ".join(lines[1:]).split(","):
            item = item.strip()
            if item.startswith("DNS:") and item[4:]:
                found_dns.append(item[4:])
            elif item.startswith("IP Address:"):
                found_ips.append(str(ipaddress.ip_address(item[11:])))
            else:
                return None
        found = ({name.lower() for name in found_dns}, {ipaddress.ip_address(ip) for ip in found_ips})
        asked = (set(dns), {ipaddress.ip_address(ip) for ip in ips})
        if any(not wanted.issubset(actual) or (exact and wanted != actual) for wanted, actual in zip(asked, found)):
            return None
        return found_dns + found_ips
    except (OSError, ValueError, UnicodeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def issue_leaf(identity: str = "home.arpa", dns_names: Sequence[str] = (), ip_addresses: Sequence[str] = (), *, dry_run: bool = False, exact: bool = False) -> dict[str, Any]:
    root = ensure_root(dry_run=dry_run)
    dns, ips = _split_sans([identity, *dns_names, *ip_addresses])
    bundle_before = _bundle_fingerprint_if_present()
    directory = cert_dir()
    safe = _leaf_stem(identity)
    leaf = directory / f"{safe}.pem"
    key = directory / f"{safe}.key.pem"
    standing_sans = _standing_leaf(leaf, key, directory / "ca.pem", dns, ips, exact=exact)
    if standing_sans is not None:
        fields = dict(identity=identity, sans=standing_sans, ca_fingerprint=root.get("ca_fingerprint"), leaf_fingerprint=_fingerprint(leaf), leaf_not_after=_not_after(leaf), bundle_fingerprint=bundle_before, bundle_preserved=True, proof="leaf-standing")
        if dry_run:
            fields["plan"] = ["ensure_root"]
        return _receipt("issue_leaf", changed=False, dry_run=dry_run, **fields)
    if dry_run:
        return _receipt("issue_leaf", changed=False, dry_run=True, identity=identity, sans=dns + ips, ca_fingerprint=root.get("ca_fingerprint"), bundle_fingerprint=bundle_before, plan=["ensure_root", "issue-leaf"])
    csr = directory / f"{safe}.csr.pem"
    alt = [*(f"DNS.{index}={value}" for index, value in enumerate(dns, 1)), *(f"IP.{index}={value}" for index, value in enumerate(ips, 1))]
    config = directory / f".{safe}.cnf"
    config.write_text("[req]\nprompt=no\ndistinguished_name=dn\nreq_extensions=ext\n[dn]\nO=HomeServer\nCN=" + identity + "\n[ext]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=@alt\n[alt]\n" + "\n".join(alt) + "\n")
    try:
        _run(["openssl", "req", "-new", "-newkey", "rsa:3072", "-nodes", "-keyout", str(key), "-out", str(csr), "-config", str(config)])
        _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key.pem"), "-CAcreateserial", "-out", str(leaf), "-days", "397", "-sha256", "-extfile", str(config), "-extensions", "ext"])
        _run(["openssl", "verify", "-CAfile", str(directory / "ca.pem"), str(leaf)])
    finally:
        csr.unlink(missing_ok=True)
        config.unlink(missing_ok=True)
    key.chmod(0o600)
    leaf.chmod(0o644)
    bundle_after = _bundle_fingerprint_if_present()
    if bundle_before != bundle_after:
        raise RuntimeError("agathodaimon-cert-bundle-changed-by-leaf")
    return _receipt("issue_leaf", changed=True, identity=identity, sans=dns + ips, ca_fingerprint=_fingerprint(directory / "ca.pem"), leaf_fingerprint=_fingerprint(leaf), leaf_not_after=_not_after(leaf), bundle_fingerprint=bundle_after, bundle_preserved=True, proof="leaf-chain-verified")


def _csr_sans(text: str) -> list[str]:
    marker = "X509v3 Subject Alternative Name:"
    try:
        start = text.splitlines().index(next(line for line in text.splitlines() if marker in line)) + 1
    except (StopIteration, ValueError):
        raise ValueError("agathodaimon-cert-csr-san-missing") from None
    sans: list[str] = []
    for line in text.splitlines()[start:]:
        line = line.strip()
        if not line or line.startswith("Signature Algorithm"):
            break
        if line.startswith("DNS:") or line.startswith("IP Address:"):
            sans.extend(item.strip().lower() for item in line.split(","))
    if not sans:
        raise ValueError("agathodaimon-cert-csr-san-missing")
    return sans


def sign_csr(csr_pem: Any) -> dict[str, Any]:
    """Auxiliary CSR signer; household private material remains in staff custody."""
    if not isinstance(csr_pem, str) or len(csr_pem.encode()) > CSR_MAX_BYTES:
        raise ValueError("agathodaimon-cert-csr-too-large")
    if "PRIVATE KEY" in csr_pem or any(ord(char) < 32 and char not in "\n\t" for char in csr_pem):
        raise ValueError("agathodaimon-cert-csr-private-key-or-control")
    identity, declared_ips = _csr_identity()
    dns, ips = _split_sans([identity, *declared_ips])
    requested = [*(f"dns:{name}" for name in dns), *(f"ip address:{ip}" for ip in ips)]
    directory = cert_dir()
    if not (directory / "ca.pem").is_file() or not (directory / "ca.key.pem").is_file():
        raise RuntimeError("agathodaimon-house-ca-unavailable")
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        csr, leaf, config = Path(temporary) / "request.pem", Path(temporary) / "leaf.pem", Path(temporary) / "sign.cnf"
        csr.write_text(csr_pem)
        try:
            verified = _run(["openssl", "req", "-in", str(csr), "-noout", "-verify", "-subject", "-text", "-nameopt", "RFC2253"]).stdout
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise ValueError("agathodaimon-cert-csr-invalid") from error
        subject = next((line.split("subject=", 1)[1] for line in verified.splitlines() if line.startswith("subject=")), "")
        if subject.lower() != f"cn={identity}":
            raise ValueError("agathodaimon-cert-csr-identity-mismatch")
        actual = _csr_sans(verified)
        if actual != requested or len(set(actual)) != len(actual):
            raise ValueError("agathodaimon-cert-csr-san-mismatch")
        config.write_text("[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=" + ",".join(item.replace("dns:", "DNS:").replace("ip address:", "IP:") for item in requested) + "\n")
        _run(["openssl", "x509", "-req", "-in", str(csr), "-CA", str(directory / "ca.pem"), "-CAkey", str(directory / "ca.key.pem"), "-CAcreateserial", "-out", str(leaf), "-days", "397", "-sha256", "-extfile", str(config), "-extensions", "ext"])
        _run(["openssl", "verify", "-CAfile", str(directory / "ca.pem"), str(leaf)])
        return _receipt("csr_sign", changed=True, identity=identity, sans=dns + ips, leaf_pem=leaf.read_text(), ca_pem=(directory / "ca.pem").read_text(), ca_fingerprint=_fingerprint(directory / "ca.pem"), leaf_fingerprint=_fingerprint(leaf), leaf_expiry=_not_after(leaf), proof="csr-chain-verified")


_CHILD_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
_CHILD_DNS_SUFFIX = ".home.arpa"
_CHILD_ROLES = {"homesi", "hometv", "homeconsole", "specula"}
_CHILD_RSA_BITS = 3072
_CHILD_CA_DN = "/O=HomeServer/OU=Child CA"
_CHILD_SUB_CA_EXTENSIONS = (
    "basicConstraints=critical,CA:TRUE,pathlen:0\n"
    "keyUsage=critical,keyCertSign,cRLSign\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always,issuer\n"
)
_CHILD_LEAF_EXTENSIONS = (
    "basicConstraints=critical,CA:FALSE\n"
    "keyUsage=critical,digitalSignature,keyEncipherment\n"
    "extendedKeyUsage=serverAuth\n"
    "subjectKeyIdentifier=hash\n"
    "authorityKeyIdentifier=keyid:always,issuer\n"
)


def _child_dns(value: Any) -> str:
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        raise Refusal("child-dns-invalid")
    name = value.lower()
    labels = name.split(".")
    if (len(labels) < 2 or labels[-1].isdigit() or name == "home.arpa"
            or not all(_CHILD_DNS_LABEL.fullmatch(label) for label in labels)):
        raise Refusal("child-dns-invalid")
    return name


def _child_bounds(fqdn: Any, lan_ip: Any, aliases: Any) -> tuple[list[str], str]:
    name = _child_dns(fqdn)
    if not name.endswith(_CHILD_DNS_SUFFIX):
        raise Refusal("child-fqdn-outside-home-arpa")
    if not isinstance(lan_ip, str):
        raise Refusal("child-lan-ipv4-invalid")
    try:
        address = str(ipaddress.IPv4Address(lan_ip))
    except ValueError:
        raise Refusal("child-lan-ipv4-invalid") from None
    if aliases is None:
        aliases = ()
    if not isinstance(aliases, (tuple, list)):
        raise Refusal("child-aliases-invalid")
    alias_names = [_child_dns(alias) for alias in aliases]
    if any(not alias.endswith(_CHILD_DNS_SUFFIX) for alias in alias_names):
        raise Refusal("child-alias-outside-home-arpa")
    return list(dict.fromkeys([name, *alias_names])), address


def _public_pem(value: Any, *labels: str) -> str:
    # OpenSSL can otherwise consume just the first object in a mixed PEM input.
    if not isinstance(value, str) or len(value) > CSR_MAX_BYTES or not value.isascii() or "PRIVATE KEY" in value:
        raise Refusal("public-pem-invalid")
    pem = value.replace("\r\n", "\n").strip(" \t\n")
    label_choices = "|".join(map(re.escape, labels))
    if not re.fullmatch(rf"-----BEGIN ({label_choices})-----\n(?:[A-Za-z0-9+/=]+\n)+-----END \1-----", pem):
        raise Refusal("public-pem-invalid")
    return pem + "\n"


def _child_ssl(command: str, *args: str | Path, input: str | None = None) -> str:
    return nidus_run(["openssl", command, *map(str, args)], check=True, input=input,
                     stdin=subprocess.DEVNULL if input is None else None).stdout


def _child_ca_pathlen(certificate: Path) -> int | None:
    extension = _child_ssl("x509", "-in", certificate, "-noout", "-ext", "basicConstraints")
    match = re.fullmatch(r"X509v3 Basic Constraints: critical\s+CA:TRUE(?:, pathlen:([0-9]+))?\s*", extension)
    if match is None:
        raise Refusal("issuing-ca-basic-constraints-invalid")
    return int(match[1]) if match[1] is not None else None


def _verify_child_chain(root_ca: Path, certificate: Path, *options: str | Path) -> None:
    _child_ssl("verify", "-x509_strict", "-check_ss_sig", "-CAfile", root_ca,
               "-no-CApath", "-no-CAstore", *options, certificate)


def _child_subject(fqdn: str) -> str:
    # The full name always goes in the SAN or CA constraint. A DN's CN is capped at 64.
    return "/CN=" + (fqdn if len(fqdn) <= 64 else "child-" + hashlib.sha256(fqdn.encode()).hexdigest()[:32])


def _child_sans(names: list[str], address: str) -> str:
    return ",".join([*(f"DNS:{name}" for name in names), f"IP:{address}"])


def _child_expiry(certificate: Path) -> datetime:
    deadline = _child_ssl("x509", "-in", certificate, "-noout", "-enddate").strip()
    timestamp = deadline.removeprefix("notAfter=").strip()
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(timestamp), timezone.utc)


def _child_issue(csr: str, issuer: Path, key: Path, output: Path, extensions: str, days: int,
                 *, subject: str) -> None:
    issuer_expiry = _child_expiry(issuer)
    remaining_days = int((issuer_expiry - datetime.now(timezone.utc)).total_seconds() // 86400)
    if remaining_days < 1:
        raise Refusal("issuer-certificate-expired")
    effective_days = min(days, remaining_days)
    config = output.with_suffix(".cnf")
    nidus_write.atomic_replace(config, ("[ext]\n" + extensions).encode(), 0o600)
    # Own the serial instead of reading or changing the legacy CA's .srl file.
    _child_ssl("x509", "-req", "-sha256", "-copy_extensions", "none", "-subj", subject,
               "-CA", issuer, "-CAkey", key, "-set_serial",
               f"0x{secrets.randbits(159) or 1:x}", "-days", str(effective_days),
               "-extfile", config, "-extensions", "ext", "-out", output, input=csr)
    # OpenSSL starts its -days clock at signing, which can cross our rounded bound.
    if _child_expiry(output) > issuer_expiry:
        raise Refusal("child-certificate-exceeds-issuer-expiry")


def _require_child_rsa3072(public_key: str) -> None:
    # Inspect only the public modulus; the RSA reader also rejects other key types.
    try:
        info = _child_ssl("rsa", "-pubin", "-noout", "-modulus", input=public_key)
    except subprocess.CalledProcessError:
        raise Refusal("child-sub-ca-key-not-rsa-3072") from None
    modulus = re.fullmatch(r"Modulus=([0-9A-Fa-f]+)", info.strip())
    if modulus is None or int(modulus[1], 16).bit_length() != _CHILD_RSA_BITS:
        raise Refusal("child-sub-ca-key-not-rsa-3072")


def _child_existing_public_key(path: Path) -> str | None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
        raise Refusal("local-sub-ca-key-not-private-regular-file")
    public_key = _child_ssl("pkey", "-in", path, "-pubout")
    _require_child_rsa3072(public_key)
    return public_key


def _child_generate_key(path: Path) -> None:
    # OpenSSL only writes to a private staging directory, never to stdout.
    _child_ssl("genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{_CHILD_RSA_BITS}", "-out", path)


def _child_request(key: Path, subject: str, names: list[str], address: str) -> str:
    return _child_ssl("req", "-new", "-sha256", "-batch", "-key", key, "-subj", subject,
                      "-addext", "subjectAltName=" + _child_sans(names, address))


def _child_receipt(primitive: str, *, proof: str, dry_run: bool = False, changed: bool = False,
                   signal: str = "none", **fields: Any) -> dict[str, Any]:
    role = _profile()
    return {"schema": "caduceus.staff.receipt.v1", "primitive": primitive,
            "role": role if role == "homeserver" or role in _CHILD_ROLES else "unknown",
            "ok": signal == "none", "changed": changed,
            "dry_run": dry_run, "proof": proof, "firstMissingSignal": signal, **fields}


def sign_child_sub_ca(csr_pem: str, fqdn: str, lan_ip: str, aliases: Sequence[str] | None = (),
                      owner_mac: str | None = None, *, dry_run: bool = False) -> dict[str, Any]:
    """Sign one verified PKCS#10 public key with the standing HomeServer root."""
    names, address = _child_bounds(fqdn, lan_ip, aliases)
    csr = _public_pem(csr_pem, "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST")
    if _profile() != "homeserver":
        raise Refusal("child-sub-ca-sign-requires-homeserver")
    if owner_mac is not None and (not isinstance(owner_mac, str) or not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", owner_mac)):
        raise Refusal("child-owner-mac-invalid")
    _child_ssl("req", "-noout", "-verify", input=csr)
    _require_child_rsa3072(_child_ssl("req", "-noout", "-pubkey", input=csr))
    with contextlib.nullcontext() if dry_run else house_ca_lock():
        directory = cert_dir()
        root_ca, root_key = directory / "ca.pem", directory / "ca.key.pem"
        ca_pem = _public_pem(root_ca.read_text(), "CERTIFICATE")
        if _child_ca_pathlen(root_ca) == 0:
            raise Refusal("standing-root-pathlen-zero")
        _verify_child_chain(root_ca, root_ca)
        fields: dict[str, Any] = dict(
            fqdn=names[0], lan_ip=address, permitted_dns=names, permitted_ip=address + "/32",
            sub_ca_pem="", ca_pem=ca_pem, ca_fingerprint=_fingerprint(root_ca),
            sub_ca_fingerprint="", sub_ca_not_after="", state_generation=_generation(), client_reinstall_required=False,
        )
        if dry_run:
            if (_child_ssl("x509", "-in", root_ca, "-noout", "-pubkey")
                    != _child_ssl("pkey", "-in", root_key, "-pubout")):
                raise Refusal("standing-root-key-mismatch")
            return _child_receipt("sign_child_sub_ca", dry_run=True, proof="child-sub-ca-sign-plan", **fields)
        constraints = ",".join([*(f"permitted;DNS:{name}" for name in names),
                                f"permitted;IP:{address}/255.255.255.255"])
        with tempfile.TemporaryDirectory(dir=directory) as staging:
            sub_ca = Path(staging) / "sub-ca.pem"
            # The signing command supplies the subject and extensions itself;
            # no CSR extensions are copied into the issued authority.
            config = _CHILD_SUB_CA_EXTENSIONS + "nameConstraints=critical," + constraints + "\n"
            _child_issue(csr, root_ca, root_key, sub_ca, config, 1825, subject=_CHILD_CA_DN + _child_subject(names[0]))
            _verify_child_chain(root_ca, sub_ca)
            fields.update(sub_ca_pem=sub_ca.read_text(), sub_ca_fingerprint=_fingerprint(sub_ca),
                          sub_ca_not_after=_not_after(sub_ca))
        return _child_receipt("sign_child_sub_ca", changed=True, proof="child-sub-ca-chain-verified", **fields)


def prepare_child_sub_ca_csr(fqdn: str, lan_ip: str, aliases: Sequence[str] | None = (), *,
                             dry_run: bool = False) -> dict[str, Any]:
    """Keep the child key local and return only its signed public request."""
    names, address = _child_bounds(fqdn, lan_ip, aliases)
    if _profile() not in _CHILD_ROLES:
        raise Refusal("child-sub-ca-prepare-requires-child")
    with contextlib.nullcontext() if dry_run else house_ca_lock():
        key = cert_dir() / "sub-ca.key.pem"
        present = _child_existing_public_key(key) is not None
        if dry_run:
            return _child_receipt("prepare_child_sub_ca_csr", dry_run=True, fqdn=names[0], lan_ip=address,
                                  csr_pem="", key_present=present, proof="child-sub-ca-csr-plan")
        with tempfile.TemporaryDirectory() as staging:
            local = key if present else Path(staging) / key.name
            if not present:
                _child_generate_key(local)
            csr = _child_request(local, _CHILD_CA_DN + _child_subject(names[0]), names, address)
            _child_ssl("req", "-noout", "-verify", input=csr)
            if not present:
                key.parent.mkdir(parents=True, exist_ok=True)
                nidus_write.atomic_replace(key, local.read_bytes(), 0o600, fsync_dir=True)
        return _child_receipt("prepare_child_sub_ca_csr", changed=not present, fqdn=names[0], lan_ip=address,
                              csr_pem=csr, key_present=True, proof="child-sub-ca-csr-verified")


def _validate_child_sub_ca(sub_ca: Path, root_ca: Path, public_key: str, names: list[str], address: str) -> None:
    if _child_ca_pathlen(root_ca) == 0 or _child_ca_pathlen(sub_ca) != 0:
        raise Refusal("child-sub-ca-pathlen-invalid")
    _verify_child_chain(root_ca, sub_ca)
    if _child_ssl("x509", "-in", sub_ca, "-noout", "-pubkey") != public_key:
        raise Refusal("local-sub-ca-key-mismatch")
    raw = _child_ssl("x509", "-in", sub_ca, "-noout", "-ext", "nameConstraints")
    lines = [line.strip() for line in raw.splitlines()]
    bounds = lines[2:]
    dns = [item.removeprefix("DNS:") for item in bounds if item.startswith("DNS:")]
    other = [item for item in bounds if not item.startswith("DNS:")]
    if (lines[:2] != ["X509v3 Name Constraints: critical", "Permitted:"]
            or other != [f"IP:{address}/255.255.255.255"]
            or any(_child_dns(name) != name or not name.endswith(_CHILD_DNS_SUFFIX) for name in dns)
            or not set(names).issubset(dns)):
        raise Refusal("child-sub-ca-name-bounds-mismatch")


_CHILD_SITE_HEADER = re.compile(
    r"\A(?P<preamble>(?:[ \t]*(?:#[^\n]*)?\n)*)[ \t]*server[ \t]*\{[ \t]*\n"
    r"(?P<listeners>(?:[ \t]*listen[ \t]+(?:80|\[::\]:80)(?:[ \t]+default_server)?[ \t]*;[ \t]*\n)+)"
    r"[ \t]*server_name[ \t]+[^;{}\n]+;[ \t]*\n"
)
_CHILD_SITE_BODY = "    # Hestia child HTTPS: retained site directives follow\n"


def _child_site(names: list[str], address: str, fullchain: Path, key: Path, *, role: str) -> tuple[Path, bytes] | None:
    root = runtime_root().resolve()
    nginx = root / "etc/nginx"
    named_site = nginx / "sites-enabled/homesi-face"
    site = named_site.resolve()
    if not site.is_relative_to(nginx) or not site.is_relative_to(root):
        raise Refusal("child-nginx-site-outside-root")
    try:
        if not stat.S_ISREG(site.stat().st_mode):
            raise Refusal("child-nginx-site-not-regular")
        source = site.read_bytes().decode("utf-8")
    except FileNotFoundError:
        if named_site.is_symlink():
            raise Refusal("child-nginx-site-unseated") from None
        if root != Path("/") or not shutil.which("nginx"):
            return None
        if role != "homesi":
            # No authority to choose or replace a different profile's nginx site.
            raise Refusal("child-nginx-site-unseated") from None
        # A HomeSI nginx without a standing site still has the Noesis loopback face.
        source = ("server {\n    listen 80;\n    server_name _;\n"
                  "    location / {\n        proxy_pass http://127.0.0.1:3015;\n"
                  "        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n}\n")
    header = _CHILD_SITE_HEADER.match(source)
    if header is None or not all(re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) for path in (fullchain, key)):
        raise Refusal("child-nginx-site-layout-unsupported")
    body = source.split(_CHILD_SITE_BODY, 1)[1] if _CHILD_SITE_BODY in source else source[header.end():]
    if re.search(r"(?m)^[ \t]*server[ \t]*\{", body):
        raise Refusal("child-nginx-site-layout-unsupported")
    names_line = "    server_name " + " ".join([*names, address]) + ";\n"
    redirect = "server {\n" + header["listeners"] + names_line + "    return 301 https://$host$request_uri;\n}\n\n"
    listeners = "".join("    listen " + ("[::]:" if "[::]:80" in line else "") + "443 ssl;\n"
                        for line in header["listeners"].splitlines())
    https = ("server {\n" + listeners + names_line + f"    ssl_certificate {fullchain};\n"
             f"    ssl_certificate_key {key};\n" + _CHILD_SITE_BODY + body)
    return site, (header["preamble"] + redirect + https).encode()


def _child_nginx_validation() -> list[str]:
    root = runtime_root()
    if root == Path("/"):
        return ["nginx", "-t"]
    # Do not signal the host service from a scratch-root invocation. The bench
    # can name a reload actuator inside its own root via the shared unit seam.
    reload_bin = os.environ.get("CADUCEUS_SYSTEMCTL_BIN")
    if not reload_bin or not Path(reload_bin).is_absolute() or not Path(reload_bin).resolve().is_relative_to(root.resolve()):
        raise Refusal("child-nginx-scratch-reload-unseated")
    nginx = root / "etc/nginx"
    return ["nginx", "-t", "-p", str(nginx), "-c", str(nginx / "nginx.conf")]


def _child_file_digest(path: Path) -> bytes | None:
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise Refusal("child-install-target-not-regular")
        return hashlib.sha256(path.read_bytes()).digest()
    except FileNotFoundError:
        return None


def install_child_sub_ca_and_leaf(fqdn: str, lan_ip: str, sub_ca_pem: str, ca_pem: str,
                                 aliases: Sequence[str] | None = (), *, dry_run: bool = False) -> dict[str, Any]:
    """Bind the constrained authority to its child key, then issue local HTTPS."""
    names, address = _child_bounds(fqdn, lan_ip, aliases)
    sub_pem = _public_pem(sub_ca_pem, "CERTIFICATE")
    root_pem = _public_pem(ca_pem, "CERTIFICATE")
    role = _profile()
    if role not in _CHILD_ROLES:
        raise Refusal("child-sub-ca-install-requires-child")
    primitive = "install_child_sub_ca_and_leaf"
    with contextlib.nullcontext() if dry_run else house_ca_lock(), tempfile.TemporaryDirectory() as staging:
        directory = cert_dir()
        if os.path.lexists(directory / "ca.key.pem"):
            raise Refusal("child-install-would-overwrite-signing-root")
        sub_key = directory / "sub-ca.key.pem"
        public_key = _child_existing_public_key(sub_key)
        if public_key is None:
            raise Refusal("local-sub-ca-key-missing")
        scratch = Path(staging)
        sub_ca, root_ca = scratch / "sub-ca.pem", scratch / "ca.pem"
        for path, pem in ((sub_ca, sub_pem), (root_ca, root_pem)):
            nidus_write.atomic_replace(path, pem.encode(), 0o600)
        _validate_child_sub_ca(sub_ca, root_ca, public_key, names, address)
        fields: dict[str, Any] = dict(fqdn=names[0], lan_ip=address, sub_ca_fingerprint=_fingerprint(sub_ca),
                                      leaf_fingerprint="", leaf_not_after="", nginx_reloaded=False)
        leaves = directory / "leaves"
        leaf, key, fullchain = (leaves / (names[0] + suffix) for suffix in (".pem", ".key.pem", ".fullchain.pem"))
        site = _child_site(names, address, fullchain, key, role=role)
        if dry_run:
            return _child_receipt(primitive, dry_run=True, proof="child-sub-ca-install-plan", **fields)
        check_nginx = _child_nginx_validation() if site is not None else None
        staged_leaf, staged_key = scratch / "leaf.pem", scratch / "leaf.key.pem"
        _child_generate_key(staged_key)
        subject = _child_subject(names[0])
        csr = _child_request(staged_key, subject, names, address)
        _child_issue(csr, sub_ca, sub_key, staged_leaf, _CHILD_LEAF_EXTENSIONS +
                     "subjectAltName=" + _child_sans(names, address) + "\n", 397, subject=subject)
        leaf_pem = staged_leaf.read_bytes()
        candidate = [(directory / root_ca.name, root_pem.encode(), 0o644),
                     (directory / sub_ca.name, sub_pem.encode(), 0o644),
                     (key, staged_key.read_bytes(), 0o600), (leaf, leaf_pem, 0o644),
                     (fullchain, leaf_pem + sub_pem.encode(), 0o644)]
        if site is not None:
            candidate.append((*site, 0o644))
        before = {path: _child_file_digest(path) for path, _, _ in candidate} if check_nginx else {}
        fingerprint, not_after = _fingerprint(staged_leaf), _not_after(staged_leaf)
        leaves.mkdir(parents=True, exist_ok=True)
        validated = reload_attempted = False

        def verify():
            nonlocal validated
            _verify_child_chain(directory / root_ca.name, leaf, "-untrusted", directory / sub_ca.name,
                                "-purpose", "sslserver")
            if check_nginx:
                _run(check_nginx, timeout=30)
                validated = True

        def reload():
            nonlocal reload_attempted
            if not validated or check_nginx is None:  # Verification failed before any service action.
                return
            if reload_attempted:  # Nidus restored the files after a failed activation.
                if any(_child_file_digest(path) != digest for path, digest in before.items()):
                    raise Refusal("child-nginx-rollback-incomplete")
                _run(check_nginx, timeout=30)
            reload_attempted = True
            _reload_nginx()

        try:
            parts = nidus_write.write([dict(path=path, candidate=data, mode=mode) for path, data, mode in candidate],
                                      verify=verify, reload=reload if check_nginx else None)
        except nidus_write.WriteError as error:
            phase = error.parts["final_receipt"]["firstMissingSignal"]
            return _child_receipt(primitive, changed=bool(error.restore_errors), signal=_child_failure(error.cause),
                                  proof="child-install-" + phase, **fields)
        fields.update(leaf_fingerprint=fingerprint, leaf_not_after=not_after, nginx_reloaded=reload_attempted)
        return _child_receipt(primitive, changed=parts["changed"], proof="child-https-chain-verified", **fields)


def _child_failure(error: Exception) -> str:
    if isinstance(error, subprocess.TimeoutExpired):
        return "agathodaimon-house-ca-timeout"
    if isinstance(error, RuntimeError) and str(error) == "agathodaimon-house-ca-busy":
        return "agathodaimon-house-ca-busy"
    return "agathodaimon-house-ca-refused"


def child_sub_ca_stop(operation: Callable[..., dict[str, Any]], *, fields: dict[str, str] | None = None) -> int:
    """Read the three stops' public inputs and return through the shared envelope."""
    from agathodaimon import _envelope

    fields = fields or {}
    request, dry_run = None, False
    try:
        request = _envelope.read_fields("fqdn", "lan_ip", "aliases", "dry-run", *fields.values(),
                                        secret=("csrPem", "subCaPem", "caPem"), max_input_bytes=4 * CSR_MAX_BYTES)
        payload = request.payload
        preview = payload.get("dry-run", False)
        if type(preview) is not bool:
            raise Refusal("child-dry-run-invalid")
        dry_run = preview
        receipt = operation(fqdn=payload.get("fqdn"), lan_ip=payload.get("lan_ip"), aliases=payload.get("aliases"),
                            dry_run=dry_run, **{arg: payload.get(name) for arg, name in fields.items()})
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
        proof = error.signal if isinstance(error, Refusal) else type(error).__name__
        receipt = _child_receipt(getattr(operation, "__name__", "child_sub_ca"), dry_run=dry_run,
                                 proof=proof, signal=_child_failure(error))
    attached = _envelope.attach(receipt, request) if request is not None else receipt
    answer = json.dumps(attached, separators=(",", ":"))
    # Even a marker in an unrelated caller field must not escape in custody.
    print(json.dumps(receipt, separators=(",", ":")) if "PRIVATE KEY" in answer else answer)
    return 0 if receipt["ok"] else 1


def _bundle_metadata(platform: str) -> dict[str, str]:
    try:
        return BUNDLE_METADATA[platform]
    except (KeyError, TypeError):
        raise ValueError("agathodaimon-cert-platform-invalid") from None


def _bundle_path(platform: str) -> Path:
    return _path("CADUCEUS_CERT_BUNDLE_DIR", "/var/lib/caduceus/certs/bundles") / _bundle_metadata(platform)["filename"]


def _assert_ca_only(path: Path, encoding: str = "pem") -> str:
    content = path.read_bytes()
    if b"PRIVATE KEY" in content:
        raise RuntimeError("agathodaimon-cert-private-key-leaked")
    command = ["openssl", "x509"]
    if encoding == "der":
        command.extend(["-inform", "DER"])
    command.extend(["-in", str(path), "-noout", "-text"])
    text = _run(command).stdout
    if "CA:TRUE" not in text:
        raise ValueError("agathodaimon-cert-bundle-not-ca")
    return _fingerprint(path, encoding)


def _assert_trust_install_ca_only(path: Path, encoding: str = "pem") -> str:
    """Validate the whole trust-install PEM, not just OpenSSL's first cert."""
    if encoding == "pem":
        content = path.read_bytes()
        if b"PRIVATE KEY" in content:
            raise RuntimeError("agathodaimon-cert-private-key-leaked")
        stripped = content.strip()
        begin = b"-----BEGIN CERTIFICATE-----"
        end = b"-----END CERTIFICATE-----"
        if (
            stripped.count(begin) != 1
            or stripped.count(end) != 1
            or not stripped.startswith(begin)
            or not stripped.endswith(end)
        ):
            raise ValueError("agathodaimon-cert-bundle-not-single-ca")
        encoded = b"".join(stripped[len(begin):-len(end)].split())
        if not encoded:
            raise ValueError("agathodaimon-cert-bundle-not-single-ca")
        try:
            base64.b64decode(encoded, validate=True)
        except ValueError:
            raise ValueError("agathodaimon-cert-bundle-not-single-ca") from None
    return _assert_ca_only(path, encoding)


def _ca_bytes_fingerprint(content: bytes, encoding: str) -> str:
    if b"PRIVATE KEY" in content:
        raise RuntimeError("agathodaimon-cert-private-key-leaked")
    command = ["openssl", "x509", "-inform", encoding.upper(), "-noout", "-text", "-fingerprint", "-sha256"]
    result = nidus_run(command, input=content, text=False, check=True).stdout.decode("ascii")
    if "CA:TRUE" not in result:
        raise ValueError("agathodaimon-cert-bundle-not-ca")
    return result.splitlines()[-1].split("=", 1)[-1]


def _bundle_bytes(source: Path, encoding: str) -> tuple[bytes, str]:
    content = source.read_bytes()
    fingerprint = _ca_bytes_fingerprint(content, "pem")
    if encoding == "der":
        content = nidus_run(["openssl", "x509", "-outform", "DER"], input=content, text=False, check=True).stdout
    if _ca_bytes_fingerprint(content, encoding) != fingerprint:
        raise RuntimeError("agathodaimon-cert-bundle-fingerprint-mismatch")
    return content, fingerprint


def _export_bundle_file(source: Path, platform: str) -> str:
    metadata = _bundle_metadata(platform)
    content, fingerprint = _bundle_bytes(source, metadata["encoding"])
    out = _bundle_path(platform)
    out.parent.mkdir(parents=True, exist_ok=True)
    nidus_write.atomic_replace(out, content, 0o644)
    return fingerprint


def bundle_export(platform: str = "linux", *, dry_run: bool = False) -> dict[str, Any]:
    _bundle_metadata(platform)
    root = ensure_root(dry_run=dry_run)
    out = _bundle_path(platform)
    if dry_run:
        return _receipt("bundle_export", changed=False, dry_run=True, platform=platform, ca_fingerprint=root.get("ca_fingerprint"), plan=["verify-root-ca", "export-ca-only"])
    source = cert_dir() / "ca.pem"
    fingerprint = _export_bundle_file(source, platform)
    return _receipt("bundle_export", changed=True, platform=platform, path=str(out), ca_fingerprint=fingerprint, bundle_fingerprint=fingerprint, ca_only=True, proof="openssl-ca-readback")


def bundle_read(platform: str) -> dict[str, Any]:
    """Auxiliary public bundle reader."""
    metadata = _bundle_metadata(platform)
    bundle = _bundle_path(platform)
    source = cert_dir() / "ca.pem"
    try:
        root_fp = _assert_ca_only(source)
    except (FileNotFoundError, ValueError, RuntimeError, subprocess.CalledProcessError):
        root_fp = None
    try:
        content = bundle.read_bytes()
        fingerprint = _ca_bytes_fingerprint(content, metadata["encoding"])
    except (FileNotFoundError, ValueError, RuntimeError, subprocess.CalledProcessError):
        fingerprint = None
    if fingerprint is None or (root_fp is not None and fingerprint != root_fp):
        if root_fp is None:
            raise ValueError("agathodaimon-cert-bundle-missing")
        content, fingerprint = _bundle_bytes(source, metadata["encoding"])
        if fingerprint != root_fp:
            raise RuntimeError("agathodaimon-cert-bundle-fingerprint-mismatch")
    return _receipt("bundle_read", changed=False, platform=platform, filename=metadata["filename"], mime_type=metadata["mime_type"], fingerprint=fingerprint, content_base64=base64.b64encode(content).decode("ascii"), proof="ca-only-readback")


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
                        os.rename(old_seat, new_seat)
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
                temporary.rename(module)  # Move a symlink inode, not its target's bytes.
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
        firstMissingSignal=signal, proof="trust-install-refusal", **fields,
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


def _nginx_safe(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and not re.search(r'[\s;{}"\'\\]', value)


def _route_options(upstream: Any, tailnet_port: Any, locations: Any, *, primitive: bool = True) -> tuple[int | None, list[dict[str, Any]] | None]:
    if primitive and (not _nginx_safe(upstream) or not upstream.startswith(("http://", "https://"))):
        raise ValueError("agathodaimon-nginx-input-invalid")
    if not primitive and upstream is not None:
        raise ValueError("agathodaimon-nginx-input-invalid")
    if tailnet_port is not None:
        if type(tailnet_port) is int:
            pass
        elif isinstance(tailnet_port, str) and re.fullmatch(r"[0-9]+", tailnet_port):
            tailnet_port = int(tailnet_port)
        else:
            raise ValueError("agathodaimon-nginx-input-invalid")
        if not 1 <= tailnet_port <= 65535:
            raise ValueError("agathodaimon-nginx-input-invalid")
    if locations is not None:
        if not isinstance(locations, list):
            raise ValueError("agathodaimon-nginx-input-invalid")
        paths = {"/"}
        for loc in locations:
            if (not isinstance(loc, dict) or not _nginx_safe(loc.get("path"))
                    or not re.match(r"^(?:=|\^~)?/", loc["path"]) or not _nginx_safe(loc.get("upstream"))
                    or not loc["upstream"].startswith(("http://", "https://"))
                    or type(loc.get("strip_authorization", False)) is not bool
                    or loc["path"] in paths):
                raise ValueError("agathodaimon-nginx-input-invalid")
            paths.add(loc["path"])
    return tailnet_port, locations


def _tailnet_name() -> str:
    try:
        executable = shutil.which("tailscale")
        if not executable:
            raise ValueError()
        result = _run([executable, "status", "--json"], timeout=30)
        name = json.loads(result.stdout)["Self"]["DNSName"]
        if not isinstance(name, str):
            raise ValueError()
        name = name.rstrip(".")
        dns, ips = _split_sans([name])
        if not name or ips or dns != [name.lower()]:
            raise ValueError()
        return dns[0]
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise ValueError("agathodaimon-portal-tailnet-name-unavailable") from None


HESTIA_HTTP = """map $http_upgrade $connection_upgrade { default upgrade; '' close; }
"""
HESTIA_TLS = """ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
ssl_prefer_server_ciphers off;
ssl_session_cache shared:HestiaSSL:10m;
ssl_session_timeout 10m;
"""
HESTIA_PROXY = """proxy_http_version 1.1;
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $connection_upgrade;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-Host $host;
proxy_hide_header X-Powered-By;
"""

_PQ_TLS_GROUPS = ("X25519MLKEM768", "SecP384r1MLKEM1024")
_CLASSICAL_TLS_GROUPS = ("X25519", "secp384r1")
_TLS_CURVE_DIRECTIVE = re.compile(r"(?m)^[ \t]*ssl_ecdh_curve\s+([^\s;#]+)\s*;")


def _openssl_read(*args: str) -> str:
    try:
        return _run(["openssl", *args], timeout=2).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return ""


def _supported_tls_groups() -> list[str]:
    # OpenSSL 3.5 publishes this listing under -tls-groups.
    advertised = _openssl_read("list", "-groups") or _openssl_read("list", "-tls-groups")
    names = set(advertised.casefold().replace(":", " ").split())
    if "p-384" in names:
        names.add("secp384r1")
    groups = [group for group in _PQ_TLS_GROUPS + _CLASSICAL_TLS_GROUPS if group.casefold() in names]
    return groups or list(_CLASSICAL_TLS_GROUPS)


def _render_hestia_tls(groups: Sequence[str] | None = None) -> str:
    selected = _supported_tls_groups() if groups is None else groups
    return _TLS_CURVE_DIRECTIVE.sub(lambda _: f"ssl_ecdh_curve {':'.join(selected)};", HESTIA_TLS, count=1)


def _policy_options(max_body_size: Any, read_timeout: Any) -> dict[str, Any]:
    if not isinstance(max_body_size, str) or not re.fullmatch(r"[0-9]+[kKmMgG]?", max_body_size):
        raise ValueError("agathodaimon-nginx-input-invalid")

    def decimal(value: Any, lower: int, upper: int) -> int:
        if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
            value = int(value)
        if type(value) is not int or not lower <= value <= upper:
            raise ValueError("agathodaimon-nginx-input-invalid")
        return value

    return {"max_body_size": max_body_size, "read_timeout": decimal(read_timeout, 1, 86400)}


def _nginx_location(path: str, upstream: str, proxy_include: Path, read_timeout: int, strip_authorization: bool = False, error_page: bool = False) -> str:
    strip = ' proxy_set_header Authorization "";' if strip_authorization else ''
    intercept = ' error_page 502 503 504 = @fallback; proxy_intercept_errors on;' if error_page else ''
    if path.startswith("^~"):
        path = "^~ " + path[2:]
    elif path.startswith("="):
        path = "= " + path[1:]
    return (f'location {path} {{ include "{proxy_include}"; proxy_buffering off; '
            f'proxy_read_timeout {read_timeout}s;{strip}{intercept} proxy_pass {upstream}; }}')


def _hestia_seat() -> dict[str, Any] | None:
    seat_id = "hestia.portal.v1"
    try:
        data = json.loads((appliance_runtime_path("seats") / (seat_id + ".json")).read_text())
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError, ValueError) as error:
        raise ValueError("agathodaimon-hestia-seat-invalid") from error
    if not isinstance(data, dict) or data.get("schema") != seat_id:
        raise ValueError("agathodaimon-hestia-seat-foreign")
    return data


def _hestia_render(row: dict[str, Any], seat: dict[str, Any] | None,
                   files: dict[str, tuple[str, str]], snippets: Path,
                   certificate: str, key_path: str) -> str:
    """Compose one complete route from already-read inputs, with no effects."""
    if not _nginx_safe(certificate) or not _nginx_safe(key_path):
        raise ValueError("agathodaimon-nginx-input-invalid")
    templates = seat.get("templates", {}) if seat else {}
    template = row.get("template")
    if seat is None and template is not None:
        raise ValueError("agathodaimon-hestia-seat-absent")
    if seat is not None:
        template = template or seat.get("fields", {}).get("template", {}).get("default")
        spec = templates.get(template)
        if not isinstance(spec, dict):
            raise ValueError("agathodaimon-hestia-template-unknown:" + str(template))
    else:
        spec = {"primitive": True}
    primitive = bool(spec.get("primitive"))
    port, locations = _route_options(row.get("upstream"), row.get("tailnet_port"), row.get("locations"), primitive=primitive)
    policy = _policy_options(row.get("max_body_size", "1m"), row.get("read_timeout", 60))
    fqdn = row.get("fqdn")
    if not isinstance(fqdn, str):
        raise ValueError("agathodaimon-nginx-input-invalid")
    names, ips = _split_sans([fqdn, *row.get("aliases", [])])
    if ips or not names or names[0] != row.get("fqdn"):
        raise ValueError("agathodaimon-nginx-input-invalid")
    includes = []
    error_pages = []
    aliases = []
    exact_locations = {loc["path"][1:] for loc in locations or [] if loc["path"].startswith("=")}
    for note, definition in (seat.get("notes", {}) if seat else {}).items():
        field = definition.get("row_field", note.replace("-", "_"))
        value = row.get(field)
        if value is None or (definition.get("kind") != "error-page" and (value is False or value == [])):
            continue
        if definition.get("templates") and template not in definition["templates"]:
            raise ValueError("agathodaimon-hestia-note-refused:" + note)
        if definition.get("kind") == "include":
            key = definition.get("choices", {}).get(value) if definition.get("choices") else definition.get("file")
            if not key or key not in files:
                raise ValueError("agathodaimon-hestia-note-refused:" + note)
            includes.append(f'include "{files[key][0]}";')
        elif definition.get("kind") == "error-page":
            if not _nginx_safe(value) or not value.startswith("/"):
                raise ValueError("agathodaimon-nginx-input-invalid")
            error_pages.append('error_page 403 404 500 502 503 504 = @fallback; '
                               f'location @fallback {{ try_files {value} =503; '
                               'add_header Cache-Control "no-cache, no-store, must-revalidate" always; '
                               'add_header Pragma "no-cache" always; add_header Expires "0" always; }')
        elif definition.get("kind") == "location" and field != "locations":
            if not isinstance(value, list):
                raise ValueError("agathodaimon-nginx-input-invalid")
            for item in value:
                if not isinstance(item, dict):
                    raise ValueError("agathodaimon-nginx-input-invalid")
                path, file = item.get("path"), item.get("file")
                if not _nginx_safe(path) or not path.startswith("/") or not _nginx_safe(file) or not file.startswith("/"):
                    raise ValueError("agathodaimon-nginx-input-invalid")
                if path in exact_locations:
                    raise ValueError("agathodaimon-nginx-input-invalid")
                exact_locations.add(path)
                aliases.append(f'location = {path} {{ alias {file}; add_header Cache-Control no-store; }}')
    locations_text = [_nginx_location(loc["path"], loc["upstream"], snippets / "proxy.conf", policy["read_timeout"], loc.get("strip_authorization", False), bool(error_pages)) for loc in locations or []]
    if primitive:
        template_body = _nginx_location('/', row["upstream"], snippets / "proxy.conf", policy["read_timeout"])
    else:
        key = spec.get("file")
        if key not in files:
            raise ValueError("agathodaimon-hestia-file-absent:" + str(key))
        template_body = files[key][1]
        for required in spec.get("requires", []):
            if row.get(required) is None or row.get(required) == "":
                raise ValueError("agathodaimon-hestia-template-hole-unfilled:" + required)
        for hole in spec.get("holes", []):
            value = row.get(hole, policy.get(hole))
            if value is None or value == "":
                raise ValueError("agathodaimon-hestia-template-hole-unfilled:" + hole)
            text = str(value)
            if not _nginx_safe(text):
                raise ValueError("agathodaimon-nginx-input-invalid")
            if hole == "root" and not text.startswith("/"):
                raise ValueError("agathodaimon-nginx-input-invalid")
            if hole == "fpm" and not text.startswith("unix:/"):
                match = re.fullmatch(r'(?:[A-Za-z0-9_.-]+|\[[A-Fa-f0-9:.]+\]):([0-9]{1,5})', text)
                if not match or not 1 <= int(match.group(1)) <= 65535:
                    raise ValueError("agathodaimon-nginx-input-invalid")
            template_body = template_body.replace("{{" + hole + "}}", text)
        missing = re.search(r"\{\{([^{}]+)\}\}", template_body)
        if missing:
            raise ValueError("agathodaimon-hestia-template-hole-unfilled:" + missing.group(1))
        template_body = template_body.rstrip()
    rendered = ' '.join([*includes, *error_pages, *aliases, *locations_text, template_body])
    shared = f'include "{snippets / "tls.conf"}"; client_max_body_size {policy["max_body_size"]};'
    common = f'ssl_certificate {certificate}; ssl_certificate_key {key_path}; {shared} {rendered}'
    result = f"server {{ listen 443 ssl; server_name {' '.join(names)}; {common} }}\n"
    if port is not None:
        result += f"server {{ listen *:{port} ssl; {common} }}\n"
    return result


def _hestia_inputs(row: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, tuple[str, str]]]:
    seat = _hestia_seat()
    if seat is None:
        return None, {}
    default = seat.get("fields", {}).get("template", {}).get("default")
    selected = row.get("template") or default
    spec = seat.get("templates", {}).get(selected)
    if not isinstance(spec, dict):
        raise ValueError("agathodaimon-hestia-template-unknown:" + str(selected))
    keys = [spec["file"]] if "file" in spec else []
    for name, note in seat.get("notes", {}).items():
        value = row.get(note.get("row_field", name.replace("-", "_")))
        if value is not None and value is not False and value != [] and note.get("templates") and selected not in note["templates"]:
            raise ValueError("agathodaimon-hestia-note-refused:" + name)
        if note.get("kind") == "include" and value is not None and value is not False:
            chosen = note.get("choices", {}).get(value) if note.get("choices") else note.get("file")
            if chosen:
                keys.append(chosen)
    root = seat.get("files_root")
    if not isinstance(root, str) or not _nginx_safe(root) or not root.startswith("/"):
        raise ValueError("agathodaimon-nginx-input-invalid")
    files = {}
    for name in keys:
        if not _nginx_safe(name) or name.startswith("/") or ".." in Path(name).parts:
            raise ValueError("agathodaimon-nginx-input-invalid")
        path = _root() / root.lstrip("/") / name
        try:
            files[name] = (str(path), path.read_text())
        except OSError:
            raise ValueError("agathodaimon-hestia-file-absent:" + str(path)) from None
    return seat, files


def _hestia_row(prior: dict[str, Any], supplied: dict[str, Any], seat: dict[str, Any] | None) -> dict[str, Any]:
    """Carry the whole row and lower seat-declared note values into it."""
    row = dict(prior)
    notes = seat.get("notes", {}) if seat else {}
    if not seat and any(value is not None for value in supplied.values()):
        raise ValueError("agathodaimon-hestia-seat-absent")
    for name, value in supplied.items():
        if value is None:
            continue
        if name == "template":
            row[name] = value
            continue
        spec = notes.get(name)
        if not isinstance(spec, dict):
            raise ValueError("unknown-field:" + name)
        if row.get("template") is None:
            row["template"] = seat.get("fields", {}).get("template", {}).get("default")
        field = spec.get("row_field", name.replace("-", "_"))
        if spec.get("kind") != "location":
            if seat.get("fields", {}).get(field, {}).get("type") == "boolean" and type(value) is not bool:
                raise ValueError("agathodaimon-nginx-input-invalid")
            row[field] = value
            continue
        values = value if isinstance(value, list) else [value]
        previous = list(row.get(field) or []) if field == "locations" else []
        for entry in values:
            if isinstance(entry, dict):
                previous.append(entry)
                continue
            if not isinstance(entry, str):
                raise ValueError("agathodaimon-nginx-input-invalid")
            at = entry.find("=", 1 if entry.startswith("=") else 0)
            if at < 1:
                raise ValueError("agathodaimon-nginx-input-invalid")
            left, right = entry[:at], entry[at + 1:]
            previous.append({"path": left, ("upstream" if field == "locations" else "file"): right})
        row[field] = previous
    return row


def apply_nginx(portal: str, upstream: str | None, certificate: str, key_path: str, aliases: Sequence[str] = (), *, tailnet_port: int | str | None = None, locations: list[dict[str, Any]] | None = None, max_body_size: Any = "1m", read_timeout: Any = 60, dry_run: bool = False, row: dict[str, Any] | None = None) -> dict[str, Any]:
    policy = _policy_options(max_body_size, read_timeout)
    if not portal:
        raise ValueError("agathodaimon-nginx-input-invalid")
    names, ips = _split_sans([portal, *aliases])
    if ips or not names or names[0] != portal:
        raise ValueError("agathodaimon-nginx-input-invalid")
    directory = _path("CADUCEUS_NGINX_DIR", "/etc/nginx/conf.d")
    snippets = _path("CADUCEUS_NGINX_SNIPPETS_DIR", "/etc/nginx/snippets/hestia")
    target = directory / f"agathodaimon-{portal.replace('.', '-')}.conf"
    legacy = directory / f"caduceus-{portal.replace('.', '-')}.conf"
    route_row = {**(row or {}), "fqdn": portal, "aliases": list(aliases), "upstream": upstream,
                 "tailnet_port": tailnet_port, "locations": locations, **policy}
    seat, files = _hestia_inputs(route_row)
    body = _hestia_render(route_row, seat, files, snippets, certificate, key_path)
    known_fields = set(seat.get("fields", {})) if seat else set()
    if seat:
        known_fields.update(note.get("row_field", name.replace("-", "_")) for name, note in seat.get("notes", {}).items())
    skipped_fields = sorted(set(route_row) - known_fields) if seat else []
    body_bytes = body.encode("utf-8")
    same = target.is_file() and target.read_bytes() == body_bytes
    legacy_present = legacy.is_file()
    if dry_run:
        return _receipt(
            "apply_nginx",
            changed=False,
            dry_run=True,
            portal=portal,
            aliases=names[1:],
            server_names=names,
            validated=False,
            reloaded=False,
            legacy_path=str(legacy),
            legacy_present=legacy_present,
            legacy_retired=False,
            legacy_remaining=legacy_present,
            replacement_written=False,
            plan=["stage-nginx", "validate-nginx", "activate-nginx"],
            commands=[["nginx", "-t"], ["systemctl", "reload-or-restart", "nginx"]],
            hestia_seat="present" if seat else "absent",
            skipped_fields=skipped_fields,
        )

    central = [(directory / "00-hestia-http.conf", HESTIA_HTTP.encode()),
               (snippets / "tls.conf", _render_hestia_tls().encode()),
               (snippets / "proxy.conf", HESTIA_PROXY.encode())]
    desired: list[tuple[Path, bytes | None]] = [*central, (target, body_bytes)]
    if legacy_present:
        desired.append((legacy, None))
    before = {path: path.read_bytes() if path.is_file() else None for path, _ in desired}
    directory.mkdir(parents=True, exist_ok=True)
    snippets.mkdir(parents=True, exist_ok=True)
    state: dict[str, Any] = {"validated": False, "rollback": False, "rollback_reloaded": False,
                             "validation_output": "", "reload_output": ""}

    def validate() -> None:
        try:
            result = _run(["nginx", "-t"], timeout=30)
            state["validation_output"] = (result.stdout + result.stderr).strip()
            state["validated"] = True
        except Exception:
            state["rollback"] = True
            raise

    def activate() -> None:
        rollback = state["rollback"] or not state["validated"]
        if rollback:
            # The shared writer calls reload even when a restore failed. Never
            # reload a mixture: first require every previous file byte back.
            if any((path.read_bytes() if path.is_file() else None) != old for path, old in before.items()):
                raise RuntimeError("agathodaimon-nginx-rollback-incomplete")
            if not state["validated"]:
                return
            _run(["nginx", "-t"], timeout=30)
        try:
            result = _reload_nginx()
            if rollback:
                state["rollback_reloaded"] = True
            else:
                state["reload_output"] = (result.stdout + result.stderr).strip()
        except Exception:
            state["rollback"] = True
            raise

    def readback() -> None:
        try:
            if any((path.read_bytes() if path.is_file() else None) != payload for path, payload in desired):
                raise RuntimeError("agathodaimon-nginx-readback-failed")
            # Nidus does not run verify/reload for an unchanged edit.
            if not state["validated"]:
                validate()
                activate()
        except Exception:
            state["rollback"] = True
            raise

    replacement_written = not same
    central_written = [str(path) for path, payload in central if before[path] != payload]
    try:
        nidus_write.write([{"path": path, "candidate": payload} for path, payload in desired],
                          verify=validate, reload=activate, readback=readback)
    except nidus_write.WriteError as error:
        steps = error.parts["attempt"]["steps"]
        failures = [f'{row["path"]}: {row.get("error_type", "error")}' for row in steps
                    if row.get("step") == "restore" and row.get("outcome") == "failed"]
        restored = not failures
        rollback_errors = [str(item) for item in error.restore_errors]
        restore_error = "; ".join([*failures, *rollback_errors]) or None
        failed_phase = error.parts["final_receipt"]["firstMissingSignal"].removesuffix("-failed")
        stage = {"verify": "validate-nginx", "reload": "activate-nginx", "readback": "stage-nginx"}.get(failed_phase, "stage-nginx")
        cause = error.cause
        output = ((cause.stdout or "") + (cause.stderr or "")).strip() if isinstance(cause, subprocess.CalledProcessError) else str(cause)
        return _receipt(
            "apply_nginx", changed=not restored or (state["validated"] and not state["rollback_reloaded"]), ok=False, portal=portal,
            aliases=names[1:], server_names=names, validated=state["validated"],
            reloaded=False, restored=restored, restore_error=restore_error,
            rollback_reloaded=state["rollback_reloaded"],
            failed_step=stage, command_output=output,
            validation_output=state["validation_output"] if state["validated"] else output,
            firstMissingSignal=f"agathodaimon-nginx-{stage}-{'timeout' if isinstance(cause, subprocess.TimeoutExpired) else 'failed'}",
            legacy_path=str(legacy), legacy_present=legacy_present,
            legacy_retired=legacy_present and not legacy.is_file(),
            legacy_remaining=legacy.is_file(), replacement_written=replacement_written,
            central_written=central_written,
            hestia_seat="present" if seat else "absent", skipped_fields=skipped_fields,
            proof="nginx-activation-refused",
        )
    legacy_remaining = legacy.is_file()
    return _receipt(
        "apply_nginx",
        changed=replacement_written or legacy_present or bool(central_written),
        portal=portal,
        aliases=names[1:],
        server_names=names,
        validated=True,
        reloaded=True,
        validation_output=state["validation_output"],
        reload_output=state["reload_output"],
        legacy_path=str(legacy),
        legacy_present=legacy_present,
        legacy_retired=legacy_present and not legacy_remaining,
        legacy_remaining=legacy_remaining,
        replacement_written=replacement_written,
        central_written=central_written,
        hestia_seat="present" if seat else "absent",
        skipped_fields=skipped_fields,
        proof="nginx-validated-and-reloaded",
    )


def constituent_lock(portal: str, lan_ip: str, aliases: Sequence[str] = (), *, dry_run: bool = False) -> dict[str, Any]:
    from agathodaimon.lib.unbound_dns.index import DnsManager, create_alias

    ip = str(ipaddress.ip_address(lan_ip))
    names, ips = _split_sans([portal, *aliases])
    if ips or not names or names[0] != portal or (portal != "home.arpa" and not portal.endswith(".home.arpa")):
        raise ValueError("agathodaimon-constituent-portal-invalid")
    manager = DnsManager(
        root_config=_path("CADUCEUS_UNBOUND_CONFIG", "/etc/unbound/unbound.conf"),
        dropin_dir=_path("CADUCEUS_UNBOUND_DROPIN_DIR", "/etc/unbound/unbound.conf.d"),
        include_path=_path("CADUCEUS_UNBOUND_INCLUDE", "/etc/unbound/unbound.conf.d/agathodaimon-local-names.conf"),
    )
    dns_names = [name for name in names if name.endswith(".home.arpa")]
    labels = [name.removesuffix(".home.arpa") for name in dns_names]
    # Admit every label before the first mutation. The DNS adapter owns A-record
    # projection and live readback; never create a device or reverse record.
    for label in labels:
        manager._alias_name(label)
    results: list[dict[str, Any]] = []
    names_bound: list[str] = []
    failure: dict[str, Any] = {}
    if not dry_run:
        for name, label in zip(dns_names, labels):
            try:
                row = create_alias(label, "home", manager=manager)
            except Exception as error:
                row = {"mutationPerformed": False, "first_failing_boundary": str(error)}
            if not isinstance(row, dict):
                row = {"mutationPerformed": False, "first_failing_boundary": "dns-alias-result-invalid"}
            results.append(row)
            if row.get("state") not in ("applied", "noop"):
                failure = {
                    "ok": False,
                    "firstMissingSignal": "agathodaimon-constituent-dns-alias-failed",
                    "first_failing_boundary": row.get("first_failing_boundary", "dns-alias-result-state-invalid"),
                    "failed_name": name,
                }
                break
            names_bound.append(name)
    return _receipt(
        "constituent_lock", changed=any(row.get("mutationPerformed", False) for row in results),
        dry_run=dry_run, portal=portal, aliases=names[1:], lan_ip=ip,
        dns_target="home.arpa", dns_names=dns_names,
        names_bound=names_bound, dns_aliases=results,
        dhcp_dns_applied=bool(dns_names) and not dry_run and not failure, dhcp_reservation_applied=False,
        dhcp_reservation="declared-only", plan=["reserve-dhcp-declared-only", *(["bind-dns"] if dns_names else [])],
        proof="declared-constituent-plan" if dry_run else "dns-alias-refused" if failure else "dns-alias-live-readback" if dns_names else "no-dns-alias-to-bind",
        **failure,
    )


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


def _portal_route_preflight(portal: str, upstream: str | None, tailnet_port: Any, locations: Any, max_body_size: Any = None, read_timeout: Any = None, notes: dict[str, Any] | None = None, aliases: Sequence[str] | None = None, require_tailnet_name: bool = True) -> tuple[dict[str, Any], str | None]:
    existing = json.loads(state_path().read_text()).get(SCHEMA, {}) if state_path().is_file() else {}
    prior = next((row for row in existing.get("portals", []) if row.get("fqdn") == portal), {})
    row = dict(prior)
    row["fqdn"] = portal
    row["upstream"] = upstream if upstream is not None else prior.get("upstream")
    row["aliases"] = aliases if aliases is not None else prior.get("aliases", [])
    row["tailnet_port"] = tailnet_port if tailnet_port is not None else prior.get("tailnet_port")
    row["locations"] = locations if locations is not None else prior.get("locations")
    supplied = {"max_body_size": max_body_size, "read_timeout": read_timeout}
    defaults = {"max_body_size": "1m", "read_timeout": 60}
    selected = {key: value if value is not None else prior.get(key, defaults[key]) for key, value in supplied.items()}
    row.update(_policy_options(**selected))
    seat = _hestia_seat()
    row = _hestia_row(row, notes or {}, seat)
    seat, files = _hestia_inputs(row)
    snippets = _path("CADUCEUS_NGINX_SNIPPETS_DIR", "/etc/nginx/snippets/hestia")
    _hestia_render(row, seat, files, snippets, str(cert_dir() / f"{portal}.pem"), str(cert_dir() / f"{portal}.key.pem"))
    if isinstance(row.get("tailnet_port"), str):
        row["tailnet_port"] = int(row["tailnet_port"])
    return row, _tailnet_name() if require_tailnet_name and row.get("tailnet_port") is not None else None


def portal_admit(portal: str, lan_ip: str, upstream: str | None, aliases: Sequence[str] | None = None, *, owner_mac: str | None = None, origin: str | None = None, claim_tiles: Sequence[str] = (), tailnet_port: Any = None, locations: Any = None, max_body_size: Any = None, read_timeout: Any = None, dry_run: bool = False, notes: dict[str, Any] | None = None) -> dict[str, Any]:
    if _profile() != "homeserver":
        return _refusal("portal_admit", "agathodaimon-portal-admit-profile-refused", portal=portal, failed_child="profile-gate")
    if owner_mac is not None and (not isinstance(owner_mac, str) or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", owner_mac)):
        raise ValueError("agathodaimon-portal-owner-invalid")
    if origin is not None and origin not in ("face", "tile"):
        raise ValueError("agathodaimon-portal-origin-invalid")
    existing = json.loads(state_path().read_text()).get(SCHEMA, {}) if state_path().is_file() else {}
    rows = existing.get("portals", [])
    prior = next((row for row in rows if row.get("fqdn") == portal), {})
    if owner_mac and prior.get("owner_mac") and prior["owner_mac"] != owner_mac:
        return _refusal("portal_admit", "agathodaimon-portal-owner-conflict", portal=portal)
    claim_requested = origin == "face" and bool(owner_mac)
    aliases = prior.get("aliases", []) if aliases is None else aliases
    if owner_mac is None:
        owner_mac = prior.get("owner_mac")
    if origin is None:
        origin = prior.get("origin")
    try:
        row, tailnet_name = _portal_route_preflight(portal, upstream, tailnet_port, locations, max_body_size, read_timeout, notes, aliases)
    except ValueError as error:
        return _refusal("portal_admit", str(error), portal=portal)
    children: list[dict[str, Any]] = []
    failed = "constituent_lock"
    try:
        locked = constituent_lock(portal, lan_ip, aliases, dry_run=dry_run)
        children.append(locked)
        if not locked.get("ok"):
            raise RuntimeError(locked["firstMissingSignal"])
        failed = "issue_leaf"
        leaf = issue_leaf(portal, [*aliases, *([tailnet_name] if tailnet_name else [])], [lan_ip], dry_run=dry_run, exact=True)
        children.append(leaf)
        if not leaf.get("ok"):
            raise RuntimeError(leaf["firstMissingSignal"])
        failed = "apply_nginx"
        applied = apply_nginx(portal, row.get("upstream"), str(cert_dir() / f"{portal}.pem"), str(cert_dir() / f"{portal}.key.pem"), aliases, tailnet_port=row.get("tailnet_port"), locations=row.get("locations"), dry_run=dry_run, max_body_size=row["max_body_size"], read_timeout=row["read_timeout"], row=row)
        children.append(applied)
        if not applied.get("ok"):
            raise RuntimeError(applied["firstMissingSignal"])
        failed = "state_commit"
        row.update({"fqdn": portal, "aliases": applied["aliases"], "lan_ip": lan_ip})
        if row.get("upstream") is None:
            row.pop("upstream", None)
        if row.get("tailnet_port") is None:
            row.pop("tailnet_port", None)
        if row.get("locations") is None:
            row.pop("locations", None)
        if owner_mac is not None:
            row["owner_mac"] = owner_mac
        if origin is not None:
            row["origin"] = origin
        claims = []
        if claim_requested:
            for old in rows:
                if old.get("fqdn") != portal and old.get("lan_ip") == lan_ip and not old.get("owner_mac"):
                    claimed = {**old, "owner_mac": owner_mac}
                    if old.get("fqdn") in claim_tiles:
                        claimed["origin"] = "tile"
                    claims.append(claimed)
        transition = {"root_fingerprint": leaf.get("ca_fingerprint"), "portals": [*claims, row], "constituents": [{"identity": portal, "lan_ip": lan_ip}]}
        committed = state_commit(transition, dry_run=dry_run)
        children.append(committed)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        return _receipt("portal_admit", changed=any(child.get("changed", False) for child in children), dry_run=dry_run, ok=False, firstMissingSignal="agathodaimon-portal-child-failed", portal=portal, failed_child=failed, child_signal=str(error), held_generation=_generation(), children=children)
    generation = committed.get("state_generation", _generation())
    return _receipt("portal_admit", changed=not dry_run, dry_run=dry_run, portal=portal, generation=generation, state_generation=generation, children=children, hestia_seat=applied.get("hestia_seat"), skipped_fields=applied.get("skipped_fields", []), proof="four-child-composition")


def portal_retire(portal: str, owner_mac: str, *, dry_run: bool = False) -> dict[str, Any]:
    from agathodaimon.lib.unbound_dns.index import DnsManager

    if _profile() != "homeserver":
        return _refusal("portal_retire", "agathodaimon-portal-retire-refused", portal=portal, failed_child="profile-gate")
    existing = json.loads(state_path().read_text()) if state_path().is_file() else {}
    old = existing.get(SCHEMA, {})
    row = next((item for item in old.get("portals", []) if item.get("fqdn") == portal), None)
    if not row or not row.get("owner_mac") or not owner_mac or row["owner_mac"] != owner_mac or row.get("origin") != "tile":
        return _refusal("portal_retire", "agathodaimon-portal-retire-refused", portal=portal)
    names, ips = _split_sans([portal, *row.get("aliases", [])])
    if ips or not names or names[0] != portal or not portal.endswith(".home.arpa"):
        return _refusal("portal_retire", "agathodaimon-portal-retire-refused", portal=portal)
    manager = DnsManager(
        root_config=_path("CADUCEUS_UNBOUND_CONFIG", "/etc/unbound/unbound.conf"),
        dropin_dir=_path("CADUCEUS_UNBOUND_DROPIN_DIR", "/etc/unbound/unbound.conf.d"),
        include_path=_path("CADUCEUS_UNBOUND_INCLUDE", "/etc/unbound/unbound.conf.d/agathodaimon-local-names.conf"),
    )
    labels = [name.removesuffix(".home.arpa") for name in names if name.endswith(".home.arpa")]
    for label in labels:
        manager._alias_name(label)
    plan = ["nginx_withdraw", "dns_withdraw", "leaf_delete", "state_retire"]
    if dry_run:
        return _receipt("portal_retire", changed=False, dry_run=True, portal=portal, plan=plan)
    directory = _path("CADUCEUS_NGINX_DIR", "/etc/nginx/conf.d")
    vhost = directory / f"agathodaimon-{portal.replace('.', '-')}.conf"
    aside = directory / f".agathodaimon-{portal.replace('.', '-')}.retiring"
    leaves = [cert_dir() / f"{portal}.pem", cert_dir() / f"{portal}.key.pem"]
    children = []
    removed_labels = []
    leaf_preimages = {}
    vhost_preimage = None
    failed = "nginx_withdraw"
    try:
        if aside.exists():
            raise RuntimeError("agathodaimon-portal-retire-staging-exists")
        if vhost.exists():
            vhost_preimage = (vhost.read_bytes(), vhost.stat().st_mode & 0o777)
            nidus_write.rename(vhost, aside)
        _run(["nginx", "-t"], timeout=30)
        _reload_nginx()
        children.append({"child": failed, "ok": True})
        failed = "dns_withdraw"
        for label in labels:
            # The shared DNS adapter also migrates gateway records and
            # reprojects other aliases.  Do not let retirement change either.
            records = manager._owned_records()
            migrated = manager._migrate_gateway_records(records)
            parts = manager._record_parts
            if list(map(parts, records)) != list(map(parts, migrated)):
                raise RuntimeError("agathodaimon-portal-dns-migration-required")
            _, gateway_before, gateway_after = manager._gateway_file_candidate()
            if gateway_before != gateway_after:
                raise RuntimeError("agathodaimon-portal-dns-migration-required")
            alias = manager._alias_name(label)
            canonical = manager.canonical_name("home")
            was_bound = manager._alias_bindings(records).get(alias) == canonical
            retained = [line for line in records if not (was_bound and parts(line)[0] == alias)]
            previous_targets = {parts(line)[0] for line in records if parts(line)[1] == "A" and parts(line)[3] is None} | manager._alias_bindings(records).keys()
            current_targets = {parts(line)[0] for line in retained if parts(line)[1] == "A" and parts(line)[3] is None} | manager._alias_bindings(retained).keys()
            projected = manager._project_aliases(retained, removed_targets=previous_targets - current_targets)
            if manager._render_owned(projected) != manager._render_owned(retained):
                raise RuntimeError("agathodaimon-portal-dns-reprojection-required")
            result = manager.remove_alias(label, "home")
            if result.get("state") not in ("applied", "noop"):
                raise RuntimeError("agathodaimon-portal-dns-withdraw-failed")
            if was_bound:
                removed_labels.append(label)
        children.append({"child": failed, "ok": True})
        failed = "leaf_delete"
        for path in leaves:
            if path.exists():
                leaf_preimages[path] = (path.read_bytes(), path.stat().st_mode & 0o777)
                path.unlink()
        children.append({"child": failed, "ok": True})
        failed = "state_retire"
        if vhost_preimage is not None:
            aside.unlink()
        value = {**old, "portals": [r for r in old.get("portals", []) if r.get("fqdn") != portal], "constituents": [r for r in old.get("constituents", []) if r.get("identity") != portal], "generation": int(old.get("generation", 0)) + 1}
        existing[SCHEMA] = value
        _write_state(existing)
        children.append({"child": failed, "ok": True})
    except Exception as error:
        rollback_errors = []
        for path, (payload, mode) in leaf_preimages.items():
            try:
                nidus_write.atomic_replace(path, payload, mode)
            except OSError as rollback:
                rollback_errors.append(str(rollback))
        for label in reversed(removed_labels):
            try:
                result = manager.create_alias(label, "home")
                if result.get("state") not in ("applied", "noop"):
                    raise RuntimeError("agathodaimon-portal-dns-restore-failed")
            except Exception as rollback:
                rollback_errors.append(str(rollback))
        if vhost_preimage is not None:
            try:
                if aside.exists():
                    nidus_write.rename(aside, vhost)
                else:
                    nidus_write.atomic_replace(vhost, *vhost_preimage)
                _run(["nginx", "-t"], timeout=30)
                _reload_nginx()
            except Exception as rollback:
                rollback_errors.append(str(rollback))
        return _receipt("portal_retire", changed=bool(rollback_errors), ok=False, firstMissingSignal="agathodaimon-portal-retire-child-failed", portal=portal, failed_child=failed, child_signal=str(error), rollback_errors=rollback_errors, children=children)
    return _receipt("portal_retire", changed=True, portal=portal, state_generation=value["generation"], children=children, proof="retirement-committed")


def _nearest_leaf_expiry(directory: Path, portals: Any) -> dict[str, Any]:
    identities = ["home.arpa"]
    if isinstance(portals, list):
        identities.extend(row["fqdn"] for row in portals
                          if isinstance(row, dict) and isinstance(row.get("fqdn"), str) and row["fqdn"])
    nearest: tuple[datetime, str, str] | None = None
    for identity in dict.fromkeys(identities):
        leaf = directory / f"{_leaf_stem(identity)}.pem"
        try:
            if not leaf.is_file():
                continue
            not_after = _not_after(leaf)
            expiry = _expiry_time(not_after)
        except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            continue
        if nearest is None or expiry < nearest[0]:
            nearest = expiry, identity, not_after
    if nearest is None:
        return {}
    expiry, identity, not_after = nearest
    return dict(nearest_leaf_identity=identity, nearest_leaf_not_after=not_after,
                nearest_leaf_days_remaining=_days_remaining(expiry))


def _read_optional_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8") if path.is_file() else ""
    except (OSError, UnicodeError):
        return ""


def _pq_posture(ca: Path, snippets: Path) -> dict[str, Any]:
    version = _openssl_read("version").partition("\n")[0]
    supported_groups = _supported_tls_groups()
    curve_match = _TLS_CURVE_DIRECTIVE.search(_read_optional_text(snippets / "tls.conf"))
    tls_curves = curve_match[1] if curve_match else None
    cert = _openssl_read("x509", "-in", str(ca), "-noout", "-text") if ca.is_file() else ""
    key_bits = re.search(r"Public-Key: \(([0-9]+) bit\)", cert)
    ssh_kex = _read_optional_text(_path("CADUCEUS_SSH_PQ_KEX_CONF", "/etc/ssh/sshd_config.d/90-homeserver-pq-kex.conf"))
    return {
        "openssl_version": version or None,
        "supported_pq_groups": [group for group in _PQ_TLS_GROUPS if group in supported_groups],
        "tls_curves": tls_curves,
        "tls_pq_active": bool(set(_PQ_TLS_GROUPS).intersection((tls_curves or "").split(":"))),
        "ca_key_bits": int(key_bits[1]) if key_bits else None,
        "ssh_pq_kex_active": any(kex in ssh_kex for kex in ("mlkem768x25519-sha256", "sntrup761x25519-sha512")),
    }


def status() -> dict[str, Any]:
    directory, path, role = cert_dir(), state_path(), _profile()
    ca = directory / "ca.pem"
    value = _receipt("status", changed=False, profile=role, root_present=ca.is_file(), bundle_installed=False, portals=[], constituents=[])
    if role != "homeserver":
        bridge_state, _ = _browser_bridge(_trust_store_layout()[0])
        value["browser_trust"] = "unsupported" if bridge_state == "unsupported" else bridge_state == "bridged"
    if value["root_present"]:
        try:
            not_after = _not_after(ca)
            value.update(ca_fingerprint=_fingerprint(ca), ca_not_after=not_after,
                         ca_days_remaining=_days_remaining(_expiry_time(not_after)))
        except FileNotFoundError:
            # A standing CA remains present even if OpenSSL is unavailable.
            pass
    ledger: dict[str, Any] = {}
    if path.is_file():
        ledger = json.loads(path.read_text()).get(SCHEMA, {})
        value.update(bundle_installed=ledger.get("bundle_installed", False), state_generation=ledger.get("generation", 0))
        if not value["root_present"] and isinstance(ledger.get("root_fingerprint"), str):
            value["ca_fingerprint"] = ledger["root_fingerprint"]
        if role == "homeserver":
            value["portals"] = ledger.get("portals", [])
            value["constituents"] = ledger.get("constituents", [])
    if role == "homeserver":
        value.update(_nearest_leaf_expiry(directory, value["portals"]))
    elif not ledger:
        _, store, _ = _trust_store_layout()
        target = store / "homeserver-house-ca.crt"
        try:
            value["bundle_installed"] = target.is_file() and bool(_assert_ca_only(target))
        except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            value["bundle_installed"] = False
    value["pq_posture"] = _pq_posture(ca, _path("CADUCEUS_NGINX_SNIPPETS_DIR", "/etc/nginx/snippets/hestia"))
    return value


def _emit(call) -> int:
    try:
        value = call()
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        value = _refusal("error", "agathodaimon-house-ca-refused")
    print(json.dumps(value, sort_keys=True))
    return 0 if value.get("ok") else 1


