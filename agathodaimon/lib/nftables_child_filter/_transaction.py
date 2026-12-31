"""Firewall live readback and coordinated change with rollback."""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Callable, Sequence

from ._policy import (
    FirewallRefused,
    _global_local_zones,
    _parse_unbound,
    _valid_unbound_zone_name,
    view_name,
)
from ._nft import (
    _expected_live_table,
    _nft_state_key,
    NftState,
    _parse_live_nft,
    _parse_nft,
)
from ._files import (
    _create_temp,
    FileImage,
    FileInstallFailure,
    _install,
    MAX_OUTPUT_BYTES,
    NFT,
    _reload_unbound,
    _restore,
    _snapshot,
    _stage_validate,
    _temp_path,
    UNBOUND_CONTROL,
    _unbound_view_missing,
    _validate_nft,
    _validate_unbound,
)

from agathodaimon._nidus.receipt_fields import nullable_signal
def _live_table(runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[bool, str]:
    ok, output, error = runner([str(NFT), "-j", "list", "table", "inet", "caduceus_child_filter"])
    if ok:
        if not isinstance(output, str):
            raise FirewallRefused("firewall-nft-live-readback-invalid")
        return True, output
    if error == "not-found":
        return False, ""
    raise FirewallRefused(error if error != "none" else "firewall-nft-live-readback-unavailable")


def _prove_live_nft(expected: NftState, expected_exists: bool,
                    runner: Callable[[list[str]], tuple[bool, str, str]], wan_if: str) -> None:
    exists, output = _live_table(runner)
    if exists != expected_exists:
        raise FirewallRefused("firewall-nft-live-table-presence-mismatch")
    if not exists:
        if expected.policies or expected.doh_resolvers:
            raise FirewallRefused("firewall-nft-live-table-presence-mismatch")
        return
    actual = _parse_live_nft(output, wan_if)
    if _nft_state_key(actual) != _nft_state_key(expected):
        raise FirewallRefused("firewall-nft-live-policy-mismatch")


def _prove_live_dns(mac: str, hostnames: list[str], global_zones: Sequence[str],
                    runner: Callable[[list[str]], tuple[bool, str, str]], *, legacy: bool = False) -> None:
    requested_view = view_name(mac)
    ok, output, error = runner([str(UNBOUND_CONTROL), "view_list_local_zones", requested_view])
    if _unbound_view_missing(output, requested_view):
        raise FirewallRefused("firewall-unbound-live-view-missing")
    if not ok:
        raise FirewallRefused(error if error != "none" else "firewall-unbound-live-readback-unavailable")
    if not isinstance(output, str) or len(output.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise FirewallRefused("firewall-unbound-live-readback-invalid")
    zones: set[tuple[str, str]] = set()
    for line in output.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'^\s*(?:local-zone:\s*)?(?:"([^"\s]+)"|([^\s"]+))\s+([a-z][a-z0-9_-]*)\s*$', line)
        if match is None:
            raise FirewallRefused("firewall-unbound-live-readback-invalid")
        name = (match.group(1) or match.group(2)).lower()
        kind = match.group(3)
        if kind not in {"refuse", "transparent"}:
            continue
        if not _valid_unbound_zone_name(name):
            raise FirewallRefused("firewall-unbound-live-readback-invalid")
        if name != "." and not name.endswith("."):
            name += "."
        pair = (name, kind)
        if pair in zones:
            raise FirewallRefused("firewall-unbound-live-readback-invalid")
        zones.add(pair)
    expected = {(".", "refuse")}
    if not legacy:
        expected.update((name, "transparent") for name in global_zones)
    expected.update((name, "transparent") for name in hostnames)
    if zones != expected:
        raise FirewallRefused("firewall-unbound-live-zone-mismatch")


def _prove_live_dns_absent(mac: str, runner: Callable[[list[str]], tuple[bool, str, str]]) -> None:
    requested_view = view_name(mac)
    ok, output, error = runner([str(UNBOUND_CONTROL), "view_list_local_zones", requested_view])
    if _unbound_view_missing(output, requested_view):
        return
    if ok:
        raise FirewallRefused("firewall-unbound-live-view-extra")
    if error != "firewall-unbound-live-view-missing":
        raise FirewallRefused("firewall-unbound-live-view-absence-unproven")


def _revision(policy: FileImage, nft: FileImage) -> str:
    digest = hashlib.sha256()
    for image in (policy, nft):
        digest.update(b"present\0" if image.exists else b"absent\0")
        payload = image.data if image.exists else b""
        digest.update(len(payload).to_bytes(8, "big"))
        digest.update(payload)
    return digest.hexdigest()


def _live_state(policies: dict[str, dict[str, Any]], doh_resolvers: Sequence[str], expected_table: bool,
                global_zones: Sequence[str], wan_if: str,
                runner: Callable[[list[str]], tuple[bool, str, str]]) -> None:
    has_set = any(policy.get("way", "allowlist") == "allowlist" and not policy.get("legacy_nft", False)
                  for policy in policies.values())
    expected = NftState(policies, tuple(doh_resolvers), has_set)
    _prove_live_nft(expected, expected_table, runner, wan_if)
    for mac, policy in policies.items():
        way = policy.get("way", "allowlist")
        if way == "blocked":
            _prove_live_dns_absent(mac, runner)
        elif way == "allowlist":
            _prove_live_dns(mac, policy["hostnames"], policy.get("legacy_global_zones", global_zones),
                            runner, legacy=policy.get("legacy_dns", False))
        else:
            raise FirewallRefused("firewall-way-invalid")


def _read_images(policy_path: Path, nft_path: Path, parents: dict[str, int],
                 unbound_config_path: Path, wan_if: str,
                 runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[FileImage, FileImage, dict[str, dict[str, Any]], tuple[str, ...], tuple[str, ...], str]:
    policy_image = _snapshot(policy_path, parents[str(policy_path.parent)])
    nft_image = _snapshot(nft_path, parents[str(nft_path.parent)])
    if policy_image.exists and not policy_image.data:
        raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
    global_zones = (_global_local_zones(unbound_config_path, runner)
                    if policy_image.exists and policy_image.data else ())
    unbound_policies = _parse_unbound(policy_image.data if policy_image.exists else b"", global_zones)
    nft_state = _parse_nft(nft_image.data, wan_if) if nft_image.exists else NftState({}, ())
    nft_allowlist = {mac for mac, item in nft_state.policies.items() if item["way"] == "allowlist"}
    if set(unbound_policies) != nft_allowlist:
        raise FirewallRefused("firewall-owned-policy-mismatch")
    policies: dict[str, dict[str, Any]] = {}
    for mac, item in nft_state.policies.items():
        if item["way"] == "blocked":
            policies[mac] = {**item, "hostnames": []}
            continue
        unbound = unbound_policies[mac]
        if unbound["ip"] != item["ip"]:
            raise FirewallRefused("firewall-owned-policy-mismatch")
        policies[mac] = {**item, "hostnames": list(unbound["hostnames"]), "legacy_dns": unbound["legacy_dns"]}
        if "legacy_global_zones" in unbound:
            policies[mac]["legacy_global_zones"] = unbound["legacy_global_zones"]
    return (policy_image, nft_image, policies, nft_state.doh_resolvers, global_zones,
            _revision(policy_image, nft_image))


def _stage_and_check(policy_path: Path, nft_path: Path, policy_parent: int, nft_parent: int,
                     policy_source: FileImage, nft_source: FileImage, policy_candidate: bytes | None,
                     nft_candidate: bytes, runner: Callable[[list[str]], tuple[bool, str, str]]) -> None:
    candidate_unbound = policy_candidate if policy_candidate is not None else b""
    valid, error = _stage_validate(
        policy_path, policy_parent, candidate_unbound, policy_source,
        lambda staged: _validate_unbound(staged, runner),
    )
    if not valid:
        raise FirewallRefused(error if error != "none" else "firewall-unbound-validator-refused")
    valid, error = _stage_validate(
        nft_path, nft_parent, nft_candidate, nft_source,
        lambda staged: _validate_nft(staged, runner),
    )
    if not valid:
        raise FirewallRefused(error if error != "none" else "firewall-nft-validator-refused")


def _apply_transaction(action: str, policy_path: Path, nft_path: Path, parents: dict[str, int],
                       policy_source: FileImage, nft_source: FileImage,
                       old_policies: dict[str, dict[str, Any]], policy_candidate: bytes | None,
                       nft_candidate: bytes, new_policies: dict[str, dict[str, Any]],
                       global_zones: Sequence[str], wan_if: str,
                       runner: Callable[[list[str]], tuple[bool, str, str]],
                       removed_mac: str | None = None) -> dict[str, Any]:
    new_policies = {mac: {key: value for key, value in policy.items() if key not in {"legacy_dns", "legacy_nft", "legacy_global_zones"}}
                    for mac, policy in new_policies.items()}
    policy_parent, nft_parent = parents[str(policy_path.parent)], parents[str(nft_path.parent)]
    expected_table = _expected_live_table(nft_source)
    old_nft_state = _parse_nft(nft_source.data, wan_if) if nft_source.exists else NftState({}, ())
    new_nft_state = _parse_nft(nft_candidate, wan_if)
    _stage_and_check(policy_path, nft_path, policy_parent, nft_parent, policy_source, nft_source,
                     policy_candidate, nft_candidate, runner)
    want_policy = policy_candidate is not None
    policy_same = policy_source.exists == want_policy and (not want_policy or policy_source.data == policy_candidate)
    nft_same = nft_source.exists and nft_source.data == nft_candidate
    if policy_same and nft_same:
        _live_state(new_policies, new_nft_state.doh_resolvers, expected_table,
                    global_zones, wan_if, runner)
        return {"ok": True, "changed": False, "revision": _revision(policy_source, nft_source),
                "rollback": "not-needed", "rollbackFiles": []}

    initial_live_exists, _initial_live_text = _live_table(runner)
    if initial_live_exists != expected_table:
        raise FirewallRefused("firewall-nft-live-table-presence-mismatch")
    if initial_live_exists:
        _prove_live_nft(old_nft_state, True, runner, wan_if)
    installed: list[tuple[Path, int, FileImage, FileImage]] = []
    policy_installed = False
    nft_installed = False
    live_changed = False
    reload_attempted = False
    try:
        if not policy_same:
            try:
                image = _install(policy_path, policy_parent, policy_candidate, policy_source)
            except FileInstallFailure as exc:
                installed.append((policy_path, policy_parent, policy_source, exc.installed))
                policy_installed = True
                raise
            installed.append((policy_path, policy_parent, policy_source, image))
            policy_installed = True
        if not nft_same:
            try:
                image = _install(nft_path, nft_parent, nft_candidate, nft_source)
            except FileInstallFailure as exc:
                installed.append((nft_path, nft_parent, nft_source, exc.installed))
                nft_installed = True
                raise
            installed.append((nft_path, nft_parent, nft_source, image))
            nft_installed = True
        batch = ((b"delete table inet caduceus_child_filter\n" if initial_live_exists else b"")
                 + nft_candidate)
        staged_name = _create_temp(nft_path, nft_parent, batch, nft_source.metadata, nft_source.xattrs)
        try:
            ok, _output, error = runner([str(NFT), "-f", str(_temp_path(nft_path, staged_name))])
        finally:
            os.unlink(staged_name, dir_fd=nft_parent)
        if not ok:
            raise FirewallRefused(error if error != "none" else "firewall-nft-apply-refused")
        live_changed = True
        if policy_installed:
            ok, _output, error = _reload_unbound(runner)
            reload_attempted = True
            if not ok:
                raise FirewallRefused(error if error != "none" else "firewall-unbound-reload-refused")

        final_policy = _snapshot(policy_path, policy_parent)
        final_nft = _snapshot(nft_path, nft_parent)
        if (not final_nft.exists or final_nft.data != nft_candidate
                or (policy_candidate is None and final_policy.exists)
                or (policy_candidate is not None and (not final_policy.exists or final_policy.data != policy_candidate))):
            raise FirewallRefused("firewall-installed-readback-mismatch")
        if final_policy.exists:
            valid, error = _validate_unbound(policy_path, runner)
            if not valid:
                raise FirewallRefused(error if error != "none" else "firewall-unbound-installed-validator-refused")
        valid, error = _validate_nft(nft_path, runner)
        if not valid:
            raise FirewallRefused(error if error != "none" else "firewall-nft-installed-validator-refused")
        _live_state(new_policies, new_nft_state.doh_resolvers, True,
                    global_zones, wan_if, runner)
        old_allowlisted = {mac for mac, policy in old_policies.items()
                           if policy.get("way", "allowlist") == "allowlist"}
        new_allowlisted = {mac for mac, policy in new_policies.items()
                           if policy.get("way", "allowlist") == "allowlist"}
        for old_mac in sorted(old_allowlisted - new_allowlisted):
            _prove_live_dns_absent(old_mac, runner)
        if removed_mac is not None and removed_mac not in new_policies:
            _prove_live_dns_absent(removed_mac, runner)
        new_revision = _revision(final_policy, final_nft)
        return {"ok": True, "changed": True, "revision": new_revision,
                "rollback": "not-needed", "rollbackFiles": []}
    except Exception as exc:
        file_results: list[dict[str, str]] = []
        for path, parent, source, installed_image in reversed(installed):
            file_results.append({"path": str(path), "state": _restore(path, parent, source, installed_image)})
        live_ok = not live_changed
        try:
            current_exists, current_text = _live_table(runner)
            current_is_candidate = False
            if current_exists:
                current_state = _parse_live_nft(current_text, wan_if)
                current_is_candidate = _nft_state_key(current_state) == _nft_state_key(new_nft_state)
                current_is_old = initial_live_exists and _nft_state_key(current_state) == _nft_state_key(old_nft_state)
            else:
                current_is_old = not initial_live_exists and not old_nft_state.policies and not old_nft_state.doh_resolvers
            if current_is_old:
                live_ok = True
            elif current_is_candidate:
                if initial_live_exists:
                    rollback_batch = b"delete table inet caduceus_child_filter\n" + nft_source.data
                    staged_name = _create_temp(nft_path, nft_parent, rollback_batch, nft_source.metadata, nft_source.xattrs)
                    try:
                        live_ok, _output, _error = runner([str(NFT), "-f", str(_temp_path(nft_path, staged_name))])
                    finally:
                        os.unlink(staged_name, dir_fd=nft_parent)
                    if live_ok:
                        _prove_live_nft(old_nft_state, True, runner, wan_if)
                else:
                    staged_name = _create_temp(nft_path, nft_parent, b"delete table inet caduceus_child_filter\n",
                                               nft_source.metadata, nft_source.xattrs)
                    try:
                        live_ok, _output, error = runner([str(NFT), "-f", str(_temp_path(nft_path, staged_name))])
                        if not live_ok and error == "not-found":
                            live_ok = True
                    finally:
                        os.unlink(staged_name, dir_fd=nft_parent)
                    if live_ok:
                        exists_after, _ = _live_table(runner)
                        live_ok = not exists_after
            else:
                live_ok = False
        except Exception:
            live_ok = False
        if policy_installed or reload_attempted:
            try:
                reload_ok, _output, _error = _reload_unbound(runner)
                rollback_reload = bool(reload_ok)
            except Exception:
                rollback_reload = False
        else:
            rollback_reload = True
        rollback_dns = bool(rollback_reload)
        if rollback_dns:
            try:
                for old_mac, old_policy in old_policies.items():
                    if old_policy.get("way", "allowlist") == "blocked":
                        _prove_live_dns_absent(old_mac, runner)
                    else:
                        _prove_live_dns(old_mac, old_policy["hostnames"], old_policy.get("legacy_global_zones", global_zones), runner,
                                        legacy=old_policy.get("legacy_dns", False))
                for added_mac in sorted(set(new_policies) - set(old_policies)):
                    _prove_live_dns_absent(added_mac, runner)
            except Exception:
                rollback_dns = False
        rollback_complete = (all(value["state"] == "restored" for value in file_results)
                             and live_ok and rollback_reload and rollback_dns)
        try:
            final_policy = _snapshot(policy_path, policy_parent)
            final_nft = _snapshot(nft_path, nft_parent)
            final_revision = _revision(final_policy, final_nft)
        except Exception:
            rollback_complete = False
            final_revision = None
        return {
            "ok": False,
            "changed": not rollback_complete,
            "revision": final_revision,
            "rollback": "restored" if rollback_complete else "failed",
            "rollbackFiles": file_results,
            "rollbackLiveNft": live_ok,
            "rollbackUnboundReload": rollback_reload,
            "rollbackDnsReadback": rollback_dns,
            "first_missing_signal": nullable_signal(str(exc) if isinstance(exc, FirewallRefused) else "firewall-transaction-failed"),
        }
