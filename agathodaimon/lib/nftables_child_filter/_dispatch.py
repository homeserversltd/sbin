"""Firewall intent dispatch and DHCP-backed device projection."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any, Callable, Sequence

from agathodaimon._envelope import EnvelopeError
from agathodaimon.lib.kea_dhcp.index import DhcpError, DhcpManager

from ._policy import (
    _admit_private,
    canonical_mac,
    DEFAULT_POLICY,
    DEFAULT_UNBOUND_CONFIG,
    FirewallRefused,
    _global_local_zones,
    _render_unbound,
    _validate_intent,
)
from ._nft import (
    DEFAULT_NFT,
    DEFAULT_NFTABLES_CONFIG,
    _expected_live_table,
    _lan_interface,
    _nft_bytes,
    NftState,
    _parse_nft,
    _wan_interface,
)
from ._files import (
    _ensure_nft_parent,
    FileImage,
    _lock_parents,
    MAX_OUTPUT_BYTES,
    _run,
)
from ._transaction import (
    _apply_transaction,
    _live_state,
    _read_images,
)

def _receipt(action: str, ok: bool, changed: bool, message: str,
             revision: str | None, first_missing_signal: str = "none", **extra: Any) -> dict[str, Any]:
    return {
        "action": action,
        "ok": ok,
        "changed": changed,
        "message": message,
        "firstMissingSignal": first_missing_signal,
        "revision": revision,
        **extra,
    }


def _dhcp_manager(factory: Any) -> Any:
    if not isinstance(factory, type) and hasattr(factory, "get_leases"):
        return factory
    if not callable(factory):
        raise FirewallRefused("firewall-dhcp-manager-unavailable")
    try:
        return factory()
    except Exception as exc:
        raise FirewallRefused("firewall-dhcp-manager-unavailable") from exc


def _get_reservations(manager: Any) -> list[dict[str, Any]]:
    try:
        values = manager.get_reservations()
    except (DhcpError, OSError, ValueError, TypeError) as exc:
        raise FirewallRefused("firewall-dhcp-reservation-readback-unavailable") from exc
    if not isinstance(values, list) or any(not isinstance(row, dict) for row in values):
        raise FirewallRefused("firewall-dhcp-reservation-readback-invalid")
    return values


def _reservation_rows(manager: Any) -> dict[str, list[dict[str, str]]]:
    rows: dict[str, list[dict[str, str]]] = {}
    for item in _get_reservations(manager):
        try:
            mac = canonical_mac(item.get("hw-address"))
        except FirewallRefused:
            continue
        ip = _admit_private(item.get("ip-address"), "firewall-dhcp-reservation-invalid")
        rows.setdefault(mac, []).append({"ip": ip, "hostname": str(item.get("hostname", ""))})
    return rows


def _router_for_ip(manager: Any, ip: str) -> str:
    try:
        config = manager.get_config()
    except (DhcpError, OSError, ValueError, TypeError) as exc:
        raise FirewallRefused("firewall-dhcp-config-readback-unavailable") from exc
    dhcp = config.get("Dhcp4", config) if isinstance(config, dict) else None
    subnets = dhcp.get("subnet4") if isinstance(dhcp, dict) else None
    if not isinstance(subnets, list):
        raise FirewallRefused("firewall-dhcp-subnets-invalid")
    address = ipaddress.IPv4Address(ip)
    matches: list[str] = []
    for subnet in subnets:
        if not isinstance(subnet, dict) or not isinstance(subnet.get("subnet"), str):
            raise FirewallRefused("firewall-dhcp-subnets-invalid")
        try:
            network = ipaddress.IPv4Network(subnet["subnet"], strict=False)
        except ValueError as exc:
            raise FirewallRefused("firewall-dhcp-subnets-invalid") from exc
        if address not in network:
            continue
        options = subnet.get("option-data", [])
        if not isinstance(options, list):
            raise FirewallRefused("firewall-dhcp-router-invalid")
        found = [value.get("data") for value in options
                 if isinstance(value, dict) and value.get("name") == "routers"]
        if len(found) != 1 or not isinstance(found[0], str):
            raise FirewallRefused("firewall-dhcp-router-ambiguous")
        routers = [part.strip() for part in found[0].split(",") if part.strip()]
        if len(routers) != 1:
            raise FirewallRefused("firewall-dhcp-router-ambiguous")
        router = _admit_private(routers[0], "firewall-dhcp-router-invalid")
        if ipaddress.IPv4Address(router) not in network:
            raise FirewallRefused("firewall-dhcp-router-invalid")
        matches.append(router)
    if len(matches) != 1:
        raise FirewallRefused("firewall-dhcp-router-ambiguous")
    return matches[0]


def _bind_policies(policies: dict[str, dict[str, Any]], manager: Any) -> dict[str, dict[str, Any]]:
    reservations = _reservation_rows(manager)
    bound: dict[str, dict[str, Any]] = {}
    for mac, policy in policies.items():
        rows = reservations.get(mac, [])
        if len(rows) != 1:
            raise FirewallRefused("firewall-dhcp-binding-mismatch")
        way = policy.get("way", "allowlist")
        if way == "blocked":
            bound[mac] = {**policy, "ip": rows[0]["ip"], "router": None, "way": "blocked"}
            continue
        if way != "allowlist" or rows[0]["ip"] != policy["ip"]:
            raise FirewallRefused("firewall-dhcp-binding-mismatch")
        bound[mac] = {**policy, "router": _router_for_ip(manager, policy["ip"]), "way": "allowlist"}
    return bound


def _lease_rows(manager: Any) -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    try:
        values = manager.get_leases()
    except (DhcpError, OSError, ValueError, TypeError) as exc:
        raise FirewallRefused("firewall-dhcp-leases-unavailable") from exc
    if not isinstance(values, list):
        raise FirewallRefused("firewall-dhcp-leases-invalid")
    observed: list[dict[str, Any]] = []
    leases: dict[str, dict[str, str]] = {}
    for item in values:
        if not isinstance(item, dict):
            continue
        lease_ip = item.get("ip-address")
        if not isinstance(lease_ip, str) or not lease_ip.strip():
            continue
        try:
            mac = canonical_mac(item.get("hw-address"))
            address = str(ipaddress.ip_address(lease_ip))
        except (FirewallRefused, ValueError, TypeError):
            continue
        hostname = item.get("hostname")
        hostname = hostname if isinstance(hostname, str) and hostname else None
        observed.append({"mac": mac, "ip": address, "hostname": hostname})
        prior = leases.get(mac)
        if prior is not None and prior["ip"] != address:
            raise FirewallRefused("firewall-dhcp-lease-ambiguous")
        leases[mac] = {"ip": address, "hostname": hostname or ""}
    return observed, leases


def _neighbor_rows(runner: Callable[[list[str]], tuple[bool, str, str]],
                   manager: Any, base_firewall_path: Path) -> list[dict[str, str]]:
    try:
        config = manager.get_config()
    except (DhcpError, OSError, ValueError, TypeError) as exc:
        raise FirewallRefused("firewall-dhcp-config-readback-unavailable") from exc
    dhcp = config.get("Dhcp4", config) if isinstance(config, dict) else None
    subnets = dhcp.get("subnet4") if isinstance(dhcp, dict) else None
    if not isinstance(subnets, list):
        raise FirewallRefused("firewall-dhcp-subnets-invalid")
    try:
        networks = [ipaddress.IPv4Network(subnet["subnet"], strict=False) for subnet in subnets]
    except (ValueError, TypeError, KeyError) as exc:
        raise FirewallRefused("firewall-dhcp-subnets-invalid") from exc
    lan_if = _lan_interface(base_firewall_path)
    ok, output, error = runner(["ip", "-j", "neigh", "show"])
    if not ok:
        raise FirewallRefused(error if error != "none" else "firewall-neighbor-readback-unavailable")
    if not isinstance(output, str) or len(output.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise FirewallRefused("firewall-neighbor-readback-invalid")
    try:
        values = json.loads(output)
    except (json.JSONDecodeError, TypeError) as exc:
        raise FirewallRefused("firewall-neighbor-readback-invalid") from exc
    if not isinstance(values, list):
        raise FirewallRefused("firewall-neighbor-readback-invalid")
    result: list[dict[str, str]] = []
    for item in values:
        if not isinstance(item, dict) or not isinstance(item.get("lladdr"), str) or not isinstance(item.get("dst"), str):
            continue
        try:
            mac = canonical_mac(item["lladdr"])
            address = ipaddress.ip_address(item["dst"])
            if isinstance(address, ipaddress.IPv4Address):
                if not any(address in network for network in networks):
                    continue
            elif not lan_if or item.get("dev") != lan_if:
                continue
            result.append({"mac": mac, "ip": str(address)})
        except (FirewallRefused, ValueError):
            continue
    return result


def _observed_projection(manager: Any, policies: dict[str, dict[str, Any]],
                         runner: Callable[[list[str]], tuple[bool, str, str]],
                         base_firewall_path: Path) -> tuple[list[dict[str, Any]], dict[str, dict[str, str]]]:
    lease_observed, leases = _lease_rows(manager)
    merged: dict[str, dict[str, Any]] = {}
    for item in lease_observed + _neighbor_rows(runner, manager, base_firewall_path):
        prior = merged.setdefault(item["mac"], {"mac": item["mac"], "ip": None, "hostname": None})
        for field in ("ip", "hostname"):
            if (item.get(field) and not (field == "ip" and prior["ip"]
                    and ipaddress.ip_address(prior["ip"]).version == 4
                    and ipaddress.ip_address(item["ip"]).version == 6)):
                prior[field] = item[field]
    rows = []
    for mac, value in sorted(merged.items()):
        registered = mac in policies
        rows.append({**value, "registered": registered,
                     "way": policies[mac].get("way", "allowlist") if registered else None})
    return rows, leases


def _enforcement(mac: str, policy: dict[str, Any], leases: dict[str, dict[str, str]],
                 *, nft_proven: bool = True) -> str:
    if not nft_proven:
        return "pending-renewal"
    if policy.get("way", "allowlist") == "blocked":
        return "applied"
    lease = leases.get(mac)
    return "pending-renewal" if lease is None or lease["ip"] != policy["ip"] else "applied"


def _enforce_readback(policy_path: Path, nft_path: Path, policy_image: FileImage, nft_image: FileImage,
                      policies: dict[str, dict[str, Any]], doh_resolvers: Sequence[str],
                      global_zones: Sequence[str], wan_if: str, revision: str, manager_factory: Any,
                      runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[Any | None, dict[str, dict[str, Any]], dict[str, dict[str, str]]]:
    expected_table = _expected_live_table(nft_image)
    if not policies:
        _live_state({}, doh_resolvers, expected_table, global_zones, wan_if, runner)
        return None, {}, {}
    manager = _dhcp_manager(manager_factory)
    bound = _bind_policies(policies, manager)
    disk_nft = _parse_nft(nft_image.data, wan_if) if nft_image.exists else NftState({}, ())
    for mac, policy in bound.items():
        if policy.get("way", "allowlist") == "allowlist" and disk_nft.policies[mac]["router"] != policy["router"]:
            raise FirewallRefused("firewall-dhcp-router-binding-mismatch")
    _live_state(bound, disk_nft.doh_resolvers, expected_table, global_zones, wan_if, runner)
    if any(policy.get("way", "allowlist") == "allowlist" for policy in bound.values()):
        _observed, leases = _lease_rows(manager)
    else:
        leases = {}
    return manager, bound, leases


def _reservation_for(manager: Any, mac: str) -> tuple[str | None, bool, str | None]:
    rows = _reservation_rows(manager).get(mac, [])
    if len(rows) > 1:
        raise FirewallRefused("firewall-dhcp-reservation-ambiguous")
    if rows:
        return rows[0]["ip"], False, None
    created = False
    returned_ip: str | None = None
    try:
        result = manager.add_reservation(mac)
        created = True
        if isinstance(result, dict) and result.get("ip-address") is not None:
            returned_ip = _admit_private(result.get("ip-address"), "firewall-dhcp-reservation-invalid")
    except (DhcpError, OSError, ValueError, TypeError) as exc:
        # update_config can complete its atomic updater before a later readback
        # fails, so inspect the native reservation door before reporting state.
        try:
            after = _reservation_rows(manager).get(mac, [])
        except FirewallRefused:
            after = []
        if len(after) == 1:
            return after[0]["ip"], True, "firewall-dhcp-reservation-update-readback-failed"
        return None, False, "firewall-dhcp-reservation-update-failed"
    try:
        after = _reservation_rows(manager).get(mac, [])
    except FirewallRefused:
        return returned_ip, created, "firewall-dhcp-reservation-readback-unavailable"
    if len(after) != 1:
        return returned_ip, created, "firewall-dhcp-reservation-readback-mismatch"
    if returned_ip is not None and after[0]["ip"] != returned_ip:
        return after[0]["ip"], created, "firewall-dhcp-reservation-readback-mismatch"
    return after[0]["ip"], created, None


def dispatch(intent: Any, *, policy_path: Path = DEFAULT_POLICY, nft_path: Path = DEFAULT_NFT,
             unbound_config_path: Path = DEFAULT_UNBOUND_CONFIG,
             base_firewall_path: Path = DEFAULT_NFTABLES_CONFIG,
             runner: Callable[[list[str]], tuple[bool, str, str]] = _run,
             dhcp_manager_factory: Any = DhcpManager) -> dict[str, Any]:
    action = intent.get("action") if isinstance(intent, dict) else "invalid"
    mac: str | None = None
    bound: dict[str, dict[str, Any]] = {}
    leases: dict[str, dict[str, str]] | None = None
    requested_way: str | None = None
    created = False
    pinned_ip: str | None = None
    revision: str | None = None
    try:
        action, mac, hostnames, supplied_revision, requested_way = _validate_intent(intent)
        policy_path, nft_path = Path(policy_path), Path(nft_path)
        unbound_config_path = Path(unbound_config_path)
        base_firewall_path = Path(base_firewall_path)
        if policy_path.name != "agathodaimon-child-policy.conf" or nft_path.name != "caduceus-child-filter.nft":
            raise FirewallRefused("firewall-owned-path-invalid")
        wan_if = _wan_interface(base_firewall_path)
        _ensure_nft_parent(nft_path, policy_path)
        with _lock_parents([policy_path, nft_path]) as parents:
            policy_image, nft_image, policies, doh_resolvers, global_zones, revision = _read_images(
                policy_path, nft_path, parents, unbound_config_path, wan_if, runner,
            )
            manager, bound, leases = _enforce_readback(
                policy_path, nft_path, policy_image, nft_image, policies, doh_resolvers,
                global_zones, wan_if, revision, dhcp_manager_factory, runner,
            )
            assert mac is None or isinstance(mac, str)
            if action == "register" and mac in bound:
                policy = bound[mac]
                pinned_ip = policy["ip"]
                return _receipt(action, True, False, "Child is already registered.", revision,
                                pinned={"ip": pinned_ip, "created": False}, mac=mac,
                                way=policy["way"], hostnames=list(policy["hostnames"]),
                                enforcement=_enforcement(mac, policy, leases or {}))
            if action in {"observed", "list"}:
                manager = manager or _dhcp_manager(dhcp_manager_factory)
                if action == "observed":
                    rows, observed_leases = _observed_projection(manager, policies, runner, base_firewall_path)
                    for row in rows:
                        item_mac = row["mac"]
                        if item_mac in bound:
                            row["enforcement"] = _enforcement(item_mac, bound[item_mac], observed_leases)
                    return _receipt(action, True, False, "Observed current leases and neighbors.", revision,
                                    observed={"devices": rows}, count=len(rows))
                rows = [{
                    "mac": item_mac,
                    "ip": bound[item_mac]["ip"],
                    "way": bound[item_mac]["way"],
                    "hostnames": list(bound[item_mac]["hostnames"]),
                    "revision": revision,
                    "enforcement": _enforcement(item_mac, bound[item_mac], leases or {}),
                } for item_mac in sorted(bound)]
                return _receipt(action, True, False, "Registered firewall children.", revision, children=rows)

            assert mac is not None
            if supplied_revision is not None and supplied_revision != revision:
                raise FirewallRefused("firewall-revision-conflict")
            if action == "whitelist-get":
                if mac not in bound:
                    raise FirewallRefused("firewall-child-not-registered")
                policy = bound[mac]
                return _receipt(action, True, False, "Read the registered child whitelist.", revision,
                                mac=mac, way=policy["way"], hostnames=list(policy["hostnames"]),
                                enforcement=_enforcement(mac, policy, leases or {}))

            if action == "register":
                manager = manager or _dhcp_manager(dhcp_manager_factory)
                observed, leases = _observed_projection(manager, policies, runner, base_firewall_path)
                if mac not in {row["mac"] for row in observed} and mac not in _reservation_rows(manager):
                    raise FirewallRefused("firewall-mac-not-observed")
                pinned_ip, created, reservation_error = _reservation_for(manager, mac)
                if reservation_error:
                    extra = {"pinned": {"ip": pinned_ip, "created": created}, "mac": mac}
                    if pinned_ip is not None:
                        extra["enforcement"] = "pending-renewal"
                    if requested_way is not None:
                        extra["way"] = requested_way
                    return _receipt(action, False, created, "Reservation readback failed.", revision,
                                    reservation_error, **extra)
                if pinned_ip is None:
                    raise FirewallRefused("firewall-dhcp-reservation-readback-mismatch")
                selected_way = requested_way or "allowlist"
                selected_names = list(hostnames or []) if selected_way == "allowlist" else []
                router = _router_for_ip(manager, pinned_ip) if selected_way == "allowlist" else None
                candidate = {key: dict(value) for key, value in bound.items()}
                selected = {"mac": mac, "ip": pinned_ip, "router": router,
                            "way": selected_way, "hostnames": selected_names}
                candidate[mac] = selected
                if any(item.get("way", "allowlist") == "allowlist" for item in candidate.values()):
                    global_zones = _global_local_zones(unbound_config_path, runner)
                candidate_unbound = _render_unbound(candidate, global_zones)
                candidate_nft = _nft_bytes(candidate, wan_if)
                transaction = _apply_transaction(action, policy_path, nft_path, parents, policy_image, nft_image,
                                                 bound, candidate_unbound, candidate_nft, candidate,
                                                 global_zones, wan_if, runner)
                if not transaction["ok"]:
                    return _receipt(action, False, bool(transaction["changed"] or created),
                                    "Firewall registration did not converge.",
                                    transaction.get("revision", revision), transaction.get("firstMissingSignal", "none"),
                                    pinned={"ip": pinned_ip, "created": created}, mac=mac, way=None,
                                    hostnames=None, enforcement=None,
                                    rollback=transaction.get("rollback", "failed"),
                                    **{key: value for key, value in transaction.items()
                                       if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})
                if selected_way == "blocked":
                    final_leases: dict[str, dict[str, str]] = {}
                else:
                    try:
                        _final_leases_observed, final_leases = _lease_rows(manager)
                    except FirewallRefused as exc:
                        return _receipt(action, False, bool(transaction["changed"] or created),
                                        "Firewall installed; lease enforcement readback is unavailable.",
                                        transaction.get("revision", revision), str(exc),
                                        pinned={"ip": pinned_ip, "created": created}, mac=mac,
                                        way=selected_way, hostnames=selected_names,
                                        enforcement="pending-renewal",
                                        rollback=transaction.get("rollback", "not-needed"))
                enforcement = _enforcement(mac, selected, final_leases)
                pending_message = enforcement == "pending-renewal"
                message = ("Firewall filter takes-hold-on-renewal when the device renews its lease."
                           if pending_message else "Child firewall registration is applied.")
                return _receipt(action, bool(transaction["ok"]), bool(transaction["changed"] or created), message,
                                transaction.get("revision", revision), transaction.get("firstMissingSignal", "none"),
                                pinned={"ip": pinned_ip, "created": created}, mac=mac, way=selected_way,
                                hostnames=selected_names, enforcement=enforcement,
                                rollback=transaction.get("rollback", "not-needed"),
                                **{key: value for key, value in transaction.items()
                                   if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})

            if action == "unregister":
                if mac not in bound:
                    raise FirewallRefused("firewall-child-not-registered")
                candidate = {key: dict(value) for key, value in bound.items() if key != mac}
                if any(item.get("way", "allowlist") == "allowlist" for item in candidate.values()):
                    global_zones = _global_local_zones(unbound_config_path, runner)
                candidate_unbound = _render_unbound(candidate, global_zones)
                transaction = _apply_transaction(action, policy_path, nft_path, parents, policy_image, nft_image,
                                                 bound, candidate_unbound, _nft_bytes(candidate, wan_if), candidate,
                                                 global_zones, wan_if, runner, removed_mac=mac)
                enforcement = (_enforcement(mac, bound[mac], leases or {})
                               if not transaction["ok"] and transaction.get("rollback") == "restored" else None)
                return _receipt(action, bool(transaction["ok"]), bool(transaction["changed"]),
                                ("Child firewall registration removed; DHCP reservation retained." if transaction["ok"]
                                 else "Child firewall removal did not converge."),
                                transaction.get("revision", revision), transaction.get("firstMissingSignal", "none"),
                                mac=mac, way=bound[mac]["way"], enforcement=enforcement,
                                rollback=transaction.get("rollback", "not-needed"),
                                **{key: value for key, value in transaction.items()
                                   if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})

            if action == "whitelist-set":
                if mac not in bound:
                    raise FirewallRefused("firewall-child-not-registered")
                if bound[mac]["way"] != "allowlist":
                    raise FirewallRefused("firewall-child-way-mismatch")
                candidate = {key: dict(value) for key, value in bound.items()}
                candidate[mac]["hostnames"] = list(hostnames or [])
                global_zones = _global_local_zones(unbound_config_path, runner)
                candidate_unbound = _render_unbound(candidate, global_zones)
                transaction = _apply_transaction(action, policy_path, nft_path, parents, policy_image, nft_image,
                                                 bound, candidate_unbound, _nft_bytes(candidate, wan_if), candidate,
                                                 global_zones, wan_if, runner)
                if not transaction["ok"]:
                    rollback_state = transaction.get("rollback", "failed")
                    fields = ({"hostnames": list(bound[mac]["hostnames"])} if rollback_state == "restored"
                              else {"attemptedHostnames": list(candidate[mac]["hostnames"])})
                    return _receipt(action, False, bool(transaction["changed"]), "Child whitelist update did not converge.",
                                    transaction.get("revision", revision), transaction.get("firstMissingSignal", "none"),
                                    mac=mac, way=bound[mac]["way"], **fields,
                                    enforcement=(_enforcement(mac, bound[mac], leases or {})
                                                 if rollback_state == "restored" else None),
                                    rollback=transaction.get("rollback", "failed"),
                                    **{key: value for key, value in transaction.items()
                                       if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})
                try:
                    _observed_leases, final_leases = _lease_rows(manager)
                except FirewallRefused as exc:
                    return _receipt(action, False, bool(transaction["changed"]),
                                    "Whitelist installed; lease enforcement readback is unavailable.",
                                    transaction.get("revision", revision), str(exc), mac=mac,
                                    way=bound[mac]["way"], hostnames=list(candidate[mac]["hostnames"]),
                                    enforcement="pending-renewal",
                                    rollback=transaction.get("rollback", "not-needed"))
                enforcement = _enforcement(mac, candidate[mac], final_leases)
                return _receipt(action, bool(transaction["ok"]), bool(transaction["changed"]),
                                "Child whitelist updated.", transaction.get("revision", revision),
                                transaction.get("firstMissingSignal", "none"), mac=mac, way="allowlist",
                                hostnames=list(candidate[mac]["hostnames"]), enforcement=enforcement,
                                rollback=transaction.get("rollback", "not-needed"),
                                **{key: value for key, value in transaction.items()
                                   if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})

            if action == "way-set":
                if mac not in bound:
                    raise FirewallRefused("firewall-child-not-registered")
                candidate = {key: dict(value) for key, value in bound.items()}
                target = candidate[mac]
                target["way"] = requested_way
                target["hostnames"] = list(hostnames or []) if requested_way == "allowlist" else []
                if requested_way == "allowlist":
                    target["router"] = _router_for_ip(manager, target["ip"])
                    global_zones = _global_local_zones(unbound_config_path, runner)
                else:
                    target["router"] = None
                candidate_unbound = _render_unbound(candidate, global_zones)
                transaction = _apply_transaction(action, policy_path, nft_path, parents, policy_image, nft_image,
                                                 bound, candidate_unbound, _nft_bytes(candidate, wan_if), candidate,
                                                 global_zones, wan_if, runner)
                if not transaction["ok"]:
                    restored = transaction.get("rollback") == "restored"
                    actual = bound[mac] if restored else target
                    return _receipt(action, False, bool(transaction["changed"]),
                                    "Firewall way update did not converge.",
                                    transaction.get("revision", revision), transaction.get("firstMissingSignal", "none"),
                                    mac=mac, way=actual["way"], hostnames=list(actual["hostnames"]),
                                    enforcement=_enforcement(mac, actual, leases or {}) if restored else None,
                                    rollback=transaction.get("rollback", "failed"),
                                    **{key: value for key, value in transaction.items()
                                       if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})
                if requested_way == "blocked":
                    final_leases: dict[str, dict[str, str]] = {}
                else:
                    try:
                        _final_leases_observed, final_leases = _lease_rows(manager)
                    except FirewallRefused as exc:
                        return _receipt(action, False, bool(transaction["changed"]),
                                        "Firewall way installed; lease enforcement readback is unavailable.",
                                        transaction.get("revision", revision), str(exc), mac=mac,
                                        way=requested_way, hostnames=list(target["hostnames"]),
                                        enforcement="pending-renewal",
                                        rollback=transaction.get("rollback", "not-needed"))
                return _receipt(action, bool(transaction["ok"]), bool(transaction["changed"]),
                                "Child firewall way updated.", transaction.get("revision", revision),
                                transaction.get("firstMissingSignal", "none"), mac=mac,
                                way=requested_way, hostnames=list(target["hostnames"]),
                                enforcement=_enforcement(mac, target, final_leases),
                                rollback=transaction.get("rollback", "not-needed"),
                                **{key: value for key, value in transaction.items()
                                   if key not in {"ok", "changed", "revision", "firstMissingSignal", "rollback"}})
            raise FirewallRefused("firewall-action-invalid")
    except Exception as exc:
        if isinstance(exc, FirewallRefused):
            signal = str(exc)
        elif isinstance(exc, (OSError, DhcpError, EnvelopeError)):
            signal = "firewall-operation-unavailable"
        else:
            signal = "firewall-operation-failed"
        extra: dict[str, Any] = {"rollback": "not-needed"}
        if mac is not None:
            extra["mac"] = mac
            if mac in bound and leases is not None:
                extra["enforcement"] = _enforcement(mac, bound[mac], leases)
                extra["way"] = bound[mac]["way"]
        if action == "register":
            extra["pinned"] = {"ip": pinned_ip, "created": created}
            if mac not in bound and requested_way is not None:
                extra["way"] = requested_way
        return _receipt(action if isinstance(action, str) else "invalid", False, created,
                        "Firewall request refused.", revision, signal, **extra)
