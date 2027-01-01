"""Household CA rotation, portal lifecycle, and certificate status."""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import re
import stat
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Sequence

from agathodaimon._nidus import unit, write as nidus_write
from agathodaimon._nidus.path import runtime_root

from agathodaimon.lib.house_ca._certificates import (
    _assert_ca_only, _bundle_path, _make_root, _split_sans, bundle_export, issue_leaf,
)
from agathodaimon.lib.house_ca._core import (
    PLATFORMS, SCHEMA, _days_remaining, _expiry_time, _fingerprint, _generation, _leaf_stem,
    _not_after, _path, _profile, _receipt, _refusal, _reload_nginx, _run, _validated_state,
    _write_state, cert_dir, state_commit, state_path,
)
from agathodaimon.lib.house_ca._nginx import (
    _PQ_TLS_GROUPS, _TLS_CURVE_DIRECTIVE, _hestia_inputs, _hestia_render, _hestia_row,
    _hestia_seat, _openssl_read, _policy_options, _supported_tls_groups, _tailnet_name,
    apply_nginx,
)
from agathodaimon.lib.house_ca._trust import _browser_bridge, _trust_store_layout
from agathodaimon._nidus.receipt_fields import nullable_signal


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
        return _receipt("rotate_ca", changed=True, ok=False, first_missing_signal=nullable_signal(signal), **fields)
    return _receipt("rotate_ca", changed=True, **fields)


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
                row = {"mutation_performed": False, "first_failing_boundary": str(error)}
            if not isinstance(row, dict):
                row = {"mutation_performed": False, "first_failing_boundary": "dns-alias-result-invalid"}
            results.append(row)
            if row.get("state") not in ("applied", "noop"):
                failure = {
                    "ok": False,
                    "first_missing_signal": "agathodaimon-constituent-dns-alias-failed",
                    "first_failing_boundary": row.get("first_failing_boundary", "dns-alias-result-state-invalid"),
                    "failed_name": name,
                }
                break
            names_bound.append(name)
    return _receipt(
        "constituent_lock", changed=any(row.get("mutation_performed", False) for row in results),
        dry_run=dry_run, portal=portal, aliases=names[1:], lan_ip=ip,
        dns_target="home.arpa", dns_names=dns_names,
        names_bound=names_bound, dns_aliases=results,
        dhcp_dns_applied=bool(dns_names) and not dry_run and not failure, dhcp_reservation_applied=False,
        dhcp_reservation="declared-only", plan=["reserve-dhcp-declared-only", *(["bind-dns"] if dns_names else [])],
        proof="declared-constituent-plan" if dry_run else "dns-alias-refused" if failure else "dns-alias-live-readback" if dns_names else "no-dns-alias-to-bind",
        **failure,
    )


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
            raise RuntimeError(nullable_signal(locked.get("first_missing_signal")) or "agathodaimon-portal-child-failed")
        failed = "issue_leaf"
        leaf = issue_leaf(portal, [*aliases, *([tailnet_name] if tailnet_name else [])], [lan_ip], dry_run=dry_run, exact=True)
        children.append(leaf)
        if not leaf.get("ok"):
            raise RuntimeError(nullable_signal(leaf.get("first_missing_signal")) or "agathodaimon-portal-child-failed")
        failed = "apply_nginx"
        applied = apply_nginx(portal, row.get("upstream"), str(cert_dir() / f"{portal}.pem"), str(cert_dir() / f"{portal}.key.pem"), aliases, tailnet_port=row.get("tailnet_port"), locations=row.get("locations"), dry_run=dry_run, max_body_size=row["max_body_size"], read_timeout=row["read_timeout"], row=row)
        children.append(applied)
        if not applied.get("ok"):
            raise RuntimeError(nullable_signal(applied.get("first_missing_signal")) or "agathodaimon-portal-child-failed")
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
        return _receipt("portal_admit", changed=any(child.get("changed", False) for child in children), dry_run=dry_run, ok=False, first_missing_signal="agathodaimon-portal-child-failed", portal=portal, failed_child=failed, child_signal=str(error), held_generation=_generation(), children=children)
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
        return _receipt("portal_retire", changed=bool(rollback_errors), ok=False, first_missing_signal="agathodaimon-portal-retire-child-failed", portal=portal, failed_child=failed, child_signal=str(error), rollback_errors=rollback_errors, children=children)
    return _receipt("portal_retire", changed=True, portal=portal, state_generation=value["generation"], children=children, proof="retirement-committed")


def _nearest_leaf_expiry(directory: Path, portals: Any) -> dict[str, Any]:
    identities = ["home.arpa"]
    if isinstance(portals, list):
        identities.extend(row["fqdn"] for row in portals
                          if isinstance(row, dict) and isinstance(row.get("fqdn"), str) and row["fqdn"])
    missing_leaves: list[str] = []
    unreadable_leaves: list[str] = []
    nearest: tuple[datetime, str, str] | None = None
    for identity in dict.fromkeys(identities):
        leaf = directory / f"{_leaf_stem(identity)}.pem"
        try:
            try:
                mode = leaf.stat().st_mode
            except (FileNotFoundError, NotADirectoryError):
                missing_leaves.append(identity)
                continue
            if not stat.S_ISREG(mode):
                missing_leaves.append(identity)
                continue
            not_after = _not_after(leaf)
            expiry = _expiry_time(not_after)
        except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            unreadable_leaves.append(identity)
            continue
        if nearest is None or expiry < nearest[0]:
            nearest = expiry, identity, not_after
    result: dict[str, Any] = dict(missing_leaves=sorted(missing_leaves), unreadable_leaves=sorted(unreadable_leaves))
    if nearest is not None:
        expiry, identity, not_after = nearest
        result.update(nearest_leaf_identity=identity, nearest_leaf_not_after=not_after,
                      nearest_leaf_days_remaining=_days_remaining(expiry))
    return result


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
