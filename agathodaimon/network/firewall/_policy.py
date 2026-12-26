"""Child-filter policy input, validation, and Unbound views."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any, Callable, Sequence

DEFAULT_POLICY = Path("/etc/unbound/unbound.conf.d/agathodaimon-child-policy.conf")
DEFAULT_UNBOUND_CONFIG = Path("/etc/unbound/unbound.conf")
HOME_ZONES = ("home.arpa.", "home.local.", "168.192.in-addr.arpa.", "10.in-addr.arpa.")
MAX_INPUT_BYTES = 8192
MAX_FQDNS = 64
MAC = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")
FQDN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\.$")
ACCESS_LINE = re.compile(r'^    access-control-view: ([0-9.]+)/32 "([a-z0-9-]+)"$')
VIEW_NAME = re.compile(r'^    name: "([a-z0-9-]+)"$')
ZONE = re.compile(r'^    local-zone: "([a-z0-9.-]+)" (refuse|transparent)$')


class FirewallRefused(ValueError):
    pass


def canonical_mac(value: Any) -> str:
    if not isinstance(value, str):
        raise FirewallRefused("firewall-mac-invalid")
    compact = value.strip().lower().replace("-", ":")
    if re.fullmatch(r"[0-9a-f]{12}", compact):
        compact = ":".join(compact[index:index + 2] for index in range(0, 12, 2))
    if not MAC.fullmatch(compact) or compact in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
        raise FirewallRefused("firewall-mac-invalid")
    return compact


def canonical_fqdns(value: Any) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_FQDNS:
        raise FirewallRefused("firewall-hostnames-invalid")
    names: set[str] = set()
    for raw in value:
        if not isinstance(raw, str) or len(raw.encode("utf-8", "ignore")) > 253:
            raise FirewallRefused("firewall-hostname-invalid")
        name = raw.lower().rstrip(".") + "."
        bare = name[:-1]
        if not FQDN.fullmatch(name) or bare == "home.arpa" or bare.endswith(".home.arpa"):
            raise FirewallRefused("firewall-hostname-invalid")
        try:
            ipaddress.ip_address(bare)
        except ValueError:
            pass
        else:
            raise FirewallRefused("firewall-hostname-invalid")
        names.add(name)
    if len(names) > MAX_FQDNS:
        raise FirewallRefused("firewall-hostnames-invalid")
    return sorted(names)


def _admit_private(value: Any, signal: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, TypeError) as exc:
        raise FirewallRefused(signal) from exc
    if (not address.is_private or address.is_unspecified or address.is_loopback
            or address.is_link_local or address.is_multicast or int(address) == 0xFFFFFFFF):
        raise FirewallRefused(signal)
    return str(address)


def view_name(mac: str) -> str:
    return "agathodaimon-child-" + mac.replace(":", "")


def _global_local_zones(path: Path, runner: Callable[[list[str]], tuple[bool, str, str]]) -> tuple[str, ...]:
    return HOME_ZONES


def _render_unbound(policies: dict[str, dict[str, Any]], global_zones: Sequence[str], *, preserve_legacy: bool = False) -> bytes | None:
    allowlisted = {mac: policy for mac, policy in policies.items()
                   if policy.get("way", "allowlist") == "allowlist"}
    if not allowlisted:
        return None
    normalized_global: set[str] = set()
    for raw in global_zones:
        if not isinstance(raw, str):
            raise FirewallRefused("firewall-operation-unavailable")
        name = raw.lower()
        if name != "." and not name.endswith("."):
            name += "."
        if name == "." or not _valid_unbound_zone_name(name):
            raise FirewallRefused("firewall-operation-unavailable")
        normalized_global.add(name)
    lines = ["server:"]
    for mac, policy in sorted(allowlisted.items()):
        lines.append(f'    access-control-view: {policy["ip"]}/32 "{view_name(mac)}"')
    for mac, policy in sorted(allowlisted.items()):
        legacy = preserve_legacy and policy.get("legacy_dns", False)
        lines.extend(("view:", f'    name: "{view_name(mac)}"'))
        if not legacy:
            lines.append("    view-first: yes")
        lines.append('    local-zone: "." refuse')
        hostnames = canonical_fqdns(policy.get("hostnames", []))
        view_global = (set(policy.get("legacy_global_zones", normalized_global))
                       if preserve_legacy else normalized_global)
        zones = set(hostnames) if legacy else view_global | set(hostnames)
        lines.extend(f'    local-zone: "{name}" transparent' for name in sorted(zones))
    return ("\n".join(lines) + "\n").encode("ascii")


def _parse_unbound(data: bytes, global_zones: Sequence[str]) -> dict[str, dict[str, Any]]:
    if not data:
        return {}
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FirewallRefused("firewall-unbound-owned-file-invalid") from exc
    if not text.endswith("\n"):
        raise FirewallRefused("firewall-unbound-owned-file-invalid")
    lines = text.splitlines()
    if not lines or lines[0] != "server:":
        raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
    access: dict[str, str] = {}
    cursor = 1
    while cursor < len(lines) and lines[cursor].startswith("    access-control-view:"):
        match = ACCESS_LINE.fullmatch(lines[cursor])
        if not match:
            raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
        ip = _admit_private(match.group(1), "firewall-unbound-owned-file-invalid")
        name = match.group(2)
        prefix = "agathodaimon-child-"
        if not name.startswith(prefix) or len(name) != len(prefix) + 12:
            raise FirewallRefused("firewall-unbound-owned-file-invalid")
        mac = canonical_mac(name[len(prefix):])
        if mac in access or name != view_name(mac):
            raise FirewallRefused("firewall-unbound-owned-file-invalid")
        access[mac] = ip
        cursor += 1
    parsed: dict[str, dict[str, Any]] = {}
    expected_global = set(global_zones)
    while cursor < len(lines):
        if lines[cursor] != "view:" or cursor + 2 >= len(lines):
            raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
        name_match = VIEW_NAME.fullmatch(lines[cursor + 1])
        legacy = lines[cursor + 2] != "    view-first: yes"
        root_index = cursor + (2 if legacy else 3)
        root_match = ZONE.fullmatch(lines[root_index]) if root_index < len(lines) else None
        if name_match is None or root_match is None or root_match.groups() != (".", "refuse"):
            raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
        name = name_match.group(1)
        prefix = "agathodaimon-child-"
        if not name.startswith(prefix) or len(name) != len(prefix) + 12:
            raise FirewallRefused("firewall-unbound-owned-file-invalid")
        mac = canonical_mac(name[len(prefix):])
        if mac in parsed or access.get(mac) is None or name != view_name(mac):
            raise FirewallRefused("firewall-unbound-policy-mismatch")
        cursor = root_index + 1
        transparent: list[str] = []
        while cursor < len(lines) and lines[cursor] != "view:":
            zone = ZONE.fullmatch(lines[cursor])
            if zone is None or zone.group(2) != "transparent":
                raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
            zone_name = zone.group(1).lower()
            if not _valid_unbound_zone_name(zone_name) or zone_name in transparent:
                raise FirewallRefused("firewall-unbound-owned-file-invalid")
            transparent.append(zone_name)
            cursor += 1
        view_global = expected_global
        if not legacy and not expected_global.issubset(set(transparent)):
            prior_global = set(HOME_ZONES[:2])
            if not prior_global.issubset(set(transparent)):
                raise FirewallRefused("firewall-unbound-policy-mismatch")
            view_global = prior_global
        names = transparent if legacy else [zone for zone in transparent if zone not in view_global]
        if len(names) > MAX_FQDNS:
            raise FirewallRefused("firewall-unbound-owned-file-invalid")
        canonical = canonical_fqdns(names)
        if canonical != sorted(names):
            raise FirewallRefused("firewall-unbound-owned-file-invalid")
        parsed[mac] = {"mac": mac, "ip": access[mac], "way": "allowlist", "hostnames": canonical, "legacy_dns": legacy}
        if not legacy and view_global != expected_global:
            parsed[mac]["legacy_global_zones"] = tuple(sorted(view_global))
    if set(parsed) != set(access):
        raise FirewallRefused("firewall-unbound-policy-mismatch")
    if _render_unbound(parsed, global_zones, preserve_legacy=True) != data:
        raise FirewallRefused("firewall-unbound-owned-file-foreign-content")
    return parsed


def _valid_unbound_zone_name(name: str) -> bool:
    if name == ".":
        return True
    bare = name[:-1] if name.endswith(".") else name
    if not bare or len(bare) > 253:
        return False
    return all(
        re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) is not None
        for label in bare.split(".")
    )


def _validate_intent(intent: Any) -> tuple[str, str | None, list[str] | None, str | None, str | None]:
    if not isinstance(intent, dict):
        raise FirewallRefused("firewall-intent-invalid")
    action = intent.get("action")
    if not isinstance(action, str) or action not in {
            "observed", "list", "register", "unregister", "whitelist-get", "whitelist-set", "way-set"}:
        raise FirewallRefused("firewall-action-invalid")
    keys = set(intent)
    if action in {"observed", "list"}:
        if keys & {"mac", "hostnames", "revision", "way"}:
            raise FirewallRefused("firewall-intent-shape-invalid")
        return action, None, None, None, None
    if action == "whitelist-get":
        if keys & {"hostnames", "revision", "way"}:
            raise FirewallRefused("firewall-intent-shape-invalid")
    elif action == "register":
        if "revision" in keys:
            raise FirewallRefused("firewall-intent-shape-invalid")
    elif action == "unregister":
        if keys & {"hostnames", "revision", "way"}:
            raise FirewallRefused("firewall-intent-shape-invalid")
    elif action == "whitelist-set":
        if "revision" not in keys or "hostnames" not in keys or "way" in keys:
            raise FirewallRefused("firewall-intent-shape-invalid")
    elif action == "way-set":
        if "revision" not in keys or "way" not in keys:
            raise FirewallRefused("firewall-intent-shape-invalid")
    way: str | None = None
    names: list[str] | None = None
    supplied_names = intent.get("hostnames")
    if (action in {"register", "way-set", "whitelist-set"} and isinstance(supplied_names, list)
            and any(isinstance(name, str) and name.lower().rstrip(".") + "." in HOME_ZONES
                    for name in supplied_names)):
        raise FirewallRefused("firewall-hostname-global-zone-conflict")
    if action == "register":
        supplied_way = intent.get("way")
        has_names = "hostnames" in keys
        if supplied_way is None:
            if has_names:
                raise FirewallRefused("firewall-intent-shape-invalid")
            way, names = "allowlist", []
        elif supplied_way not in ("blocked", "allowlist"):
            raise FirewallRefused("firewall-way-invalid")
        elif supplied_way == "blocked":
            if has_names:
                raise FirewallRefused("firewall-way-hostnames-refused")
            way, names = "blocked", []
        else:
            if not has_names:
                raise FirewallRefused("firewall-allowlist-empty")
            names = canonical_fqdns(intent["hostnames"])
            if not names:
                raise FirewallRefused("firewall-allowlist-empty")
            way = "allowlist"
    elif action == "way-set":
        way = intent["way"]
        if way not in ("blocked", "allowlist"):
            raise FirewallRefused("firewall-way-invalid")
        if way == "blocked":
            if "hostnames" in keys:
                raise FirewallRefused("firewall-way-hostnames-refused")
            names = []
        else:
            if "hostnames" not in keys:
                raise FirewallRefused("firewall-allowlist-empty")
            names = canonical_fqdns(intent["hostnames"])
            if not names:
                raise FirewallRefused("firewall-allowlist-empty")
    elif action == "whitelist-set":
        names = canonical_fqdns(intent["hostnames"])
    if names is not None and set(names) & set(HOME_ZONES):
        raise FirewallRefused("firewall-hostname-global-zone-conflict")
    mac = canonical_mac(intent.get("mac"))
    revision = intent.get("revision") if "revision" in keys else None
    if "revision" in keys and (not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{64}", revision)):
        raise FirewallRefused("firewall-revision-invalid")
    if action in {"whitelist-set", "way-set"} and revision is None:
        raise FirewallRefused("firewall-revision-invalid")
    return action, mac, names, revision, way
