"""Child-filter nftables configuration and state normalization."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from ._policy import (
    _admit_private,
    canonical_mac,
    FirewallRefused,
)
from ._files import (
    FileImage,
    MAX_FILE_BYTES,
    MAX_OUTPUT_BYTES,
)

DEFAULT_NFT = Path("/etc/nftables.d/caduceus-child-filter.nft")
DEFAULT_NFTABLES_CONFIG = Path("/etc/nftables.conf")
WAN_DEFINE = re.compile(r'^\s*define\s+wan_if\s*=\s*(?:"([A-Za-z0-9_.-]{1,15})"|([A-Za-z0-9_.-]{1,15}))\s*(?:#.*)?$')
LAN_DEFINE = re.compile(r'^\s*define\s+lan_if\s*=\s*(?:"([A-Za-z0-9_.-]{1,15})"|([A-Za-z0-9_.-]{1,15}))\s*(?:#.*)?$')


@dataclass(frozen=True)
class NftState:
    policies: dict[str, dict[str, Any]]
    doh_resolvers: tuple[str, ...]
    has_set: bool = False


def _wan_interface(path: Path) -> str:
    try:
        data = path.read_bytes()
        if len(data) > MAX_FILE_BYTES or b"\x00" in data:
            raise ValueError("unusable nftables config")
        text = data.decode("ascii")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise FirewallRefused("firewall-operation-unavailable") from exc
    values: list[str] = []
    for line in text.splitlines():
        if not re.match(r"^\s*define\s+wan_if\b", line):
            continue
        match = WAN_DEFINE.fullmatch(line)
        if match is None:
            raise FirewallRefused("firewall-operation-unavailable")
        values.append(match.group(1) or match.group(2))
    if len(values) != 1:
        raise FirewallRefused("firewall-operation-unavailable")
    return values[0]


def _lan_interface(path: Path) -> str | None:
    try:
        data = path.read_bytes()
        if len(data) > MAX_FILE_BYTES or b"\x00" in data:
            return None
        text = data.decode("ascii")
    except (OSError, UnicodeDecodeError):
        return None
    lines = [line for line in text.splitlines() if re.match(r"^\s*define\s+lan_if\b", line)]
    if len(lines) != 1:
        return None
    match = LAN_DEFINE.fullmatch(lines[0])
    return (match.group(1) or match.group(2)) if match else None


def _resolver_addresses() -> tuple[str, ...]:
    try:
        from agathodaimon.lib.unbound_dns.resolver import ResolverControl
        presets = ResolverControl.PRESETS
        if not isinstance(presets, dict) or not presets:
            raise ValueError("resolver presets are unavailable")
        addresses: set[str] = set()
        for preset in presets.values():
            values = preset[0]
            if not isinstance(values, list) or not values:
                raise ValueError("resolver preset has no IPv4 addresses")
            for value in values:
                if not isinstance(value, str):
                    raise ValueError("resolver address is not text")
                address = ipaddress.ip_address(value)
                if not isinstance(address, ipaddress.IPv4Address):
                    raise ValueError("resolver address is not IPv4")
                addresses.add(str(address))
        return tuple(sorted(addresses))
    except Exception as exc:
        raise FirewallRefused("firewall-nft-resolver-presets-invalid") from exc


def _canonical_resolvers(values: Sequence[str]) -> tuple[str, ...]:
    if not isinstance(values, (list, tuple)):
        raise FirewallRefused("firewall-nft-owned-file-invalid")
    addresses: list[str] = []
    for value in values:
        if not isinstance(value, str):
            raise FirewallRefused("firewall-nft-owned-file-invalid")
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise FirewallRefused("firewall-nft-owned-file-invalid") from exc
        if not isinstance(address, ipaddress.IPv4Address):
            raise FirewallRefused("firewall-nft-owned-file-invalid")
        addresses.append(str(address))
    if len(addresses) != len(set(addresses)):
        raise FirewallRefused("firewall-nft-owned-file-invalid")
    return tuple(sorted(addresses))


def _nft_bytes(policies: dict[str, dict[str, Any]], wan_if: str,
               doh_resolvers: Sequence[str] | None = None, *, preserve_legacy: bool = False) -> bytes:
    allowlisted = {mac: policy for mac, policy in policies.items()
                   if policy.get("way", "allowlist") == "allowlist"}
    modern = {mac: policy for mac, policy in allowlisted.items()
              if not (preserve_legacy and policy.get("legacy_nft", False))}
    if modern:
        resolvers = _canonical_resolvers(doh_resolvers) if doh_resolvers is not None else _resolver_addresses()
        if doh_resolvers is None and not resolvers:
            raise FirewallRefused("firewall-nft-resolver-presets-invalid")
    else:
        resolvers = ()
    lines = ["table inet caduceus_child_filter {"]
    if modern:
        lines.extend(("    set doh_resolvers {", "        type ipv4_addr",
                      "        elements = { " + ", ".join(resolvers) + " }", "    }"))
    lines.extend(("    chain forward {", "        type filter hook forward priority -5; policy accept;"))
    for mac, policy in sorted(policies.items()):
        way = policy.get("way", "allowlist")
        if way == "blocked":
            lines.append(f'        ether saddr {mac} oifname "{wan_if}" drop')
            continue
        if way != "allowlist":
            raise FirewallRefused("firewall-way-invalid")
        ip, router = policy["ip"], policy["router"]
        lines.append(f"        ether saddr {mac} ip saddr {ip} udp dport 53 ip daddr != {router} drop")
        lines.append(f"        ether saddr {mac} ip saddr {ip} tcp dport 53 ip daddr != {router} drop")
        if preserve_legacy and policy.get("legacy_nft", False):
            continue
        lines.append(f'        ether saddr {mac} oifname "{wan_if}" udp dport 853 drop')
        lines.append(f'        ether saddr {mac} oifname "{wan_if}" tcp dport 853 drop')
        lines.append(f'        ether saddr {mac} oifname "{wan_if}" ip daddr @doh_resolvers tcp dport 443 drop')
        lines.append(f'        ether saddr {mac} oifname "{wan_if}" ip daddr @doh_resolvers udp dport 443 drop')
    lines.extend(("    }", "}"))
    return ("\n".join(lines) + "\n").encode("ascii")


def _nft_inert_bytes(data: bytes) -> bool:
    return all(not line.strip() or line.lstrip().startswith(b"#") for line in data.splitlines())


def _policy_state(rules: list[dict[str, Any]], doh_resolvers: tuple[str, ...],
                  *, signal: str, has_set: bool) -> NftState:
    seen: set[tuple[tuple[str, Any], ...]] = set()
    grouped: dict[str, dict[str, Any]] = {}
    counts: dict[str, dict[str, set[str]]] = {}
    for rule in rules:
        key = tuple(sorted(rule.items()))
        if key in seen:
            raise FirewallRefused(signal)
        seen.add(key)
        mac = rule.get("mac")
        if not isinstance(mac, str):
            raise FirewallRefused(signal)
        prior = grouped.get(mac)
        keys = set(rule)
        if keys == {"mac", "oifname"} and rule.get("oifname") is not None:
            if prior is not None:
                raise FirewallRefused(signal)
            grouped[mac] = {"mac": mac, "way": "blocked", "ip": None,
                            "router": None, "hostnames": []}
            counts[mac] = {"blocked": {"one"}}
            continue
        if keys == {"mac", "ip", "protocol", "dport", "router"} and rule.get("dport") == 53:
            category = "dns"
        elif keys == {"mac", "oifname", "protocol", "dport"} and rule.get("dport") == 853:
            category = "dot"
        elif (keys == {"mac", "oifname", "protocol", "dport", "doh"}
              and rule.get("dport") == 443 and rule.get("doh") == "doh_resolvers"):
            category = "doh"
        else:
            raise FirewallRefused(signal)
        if prior is not None and prior.get("way") != "allowlist":
            raise FirewallRefused(signal)
        protocol = rule.get("protocol")
        if protocol not in {"tcp", "udp"}:
            raise FirewallRefused(signal)
        if category == "dns":
            ip = _admit_private(rule.get("ip"), signal)
            router = _admit_private(rule.get("router"), signal)
            if prior is None:
                grouped[mac] = {"mac": mac, "way": "allowlist", "ip": ip,
                                "router": router, "hostnames": []}
            elif prior["ip"] is None and prior["router"] is None:
                prior["ip"], prior["router"] = ip, router
            elif prior["ip"] != ip or prior["router"] != router:
                raise FirewallRefused(signal)
        else:
            if rule.get("oifname") is None:
                raise FirewallRefused(signal)
            if prior is None:
                grouped[mac] = {"mac": mac, "way": "allowlist", "ip": None,
                                "router": None, "hostnames": []}
        protocols = counts.setdefault(mac, {}).setdefault(category, set())
        if protocol in protocols:
            raise FirewallRefused(signal)
        protocols.add(protocol)
    for mac, policy in grouped.items():
        if policy["way"] == "blocked":
            if counts[mac] != {"blocked": {"one"}}:
                raise FirewallRefused(signal)
            continue
        expected = {"dns": {"tcp", "udp"}, "dot": {"tcp", "udp"}, "doh": {"tcp", "udp"}}
        legacy = counts.get(mac) == {"dns": {"tcp", "udp"}}
        if (not legacy and counts.get(mac) != expected) or policy["ip"] is None or policy["router"] is None:
            raise FirewallRefused(signal)
        policy["legacy_nft"] = legacy
    modern = any(policy["way"] == "allowlist" and not policy.get("legacy_nft") for policy in grouped.values())
    if modern != has_set:
        raise FirewallRefused(signal)
    return NftState(grouped, doh_resolvers, has_set)


def _parse_nft(data: bytes, wan_if: str) -> NftState:
    if _nft_inert_bytes(data):
        return NftState({}, ())
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FirewallRefused("firewall-nft-owned-file-invalid") from exc
    if not text.endswith("\n"):
        raise FirewallRefused("firewall-nft-owned-file-invalid")
    lines = text.splitlines()
    if len(lines) < 5 or lines[0] != "table inet caduceus_child_filter {" or lines[-1] != "}":
        raise FirewallRefused("firewall-nft-owned-file-foreign-content")
    cursor = 1
    resolvers: tuple[str, ...] = ()
    has_set = cursor < len(lines) and lines[cursor] == "    set doh_resolvers {"
    if has_set:
        if cursor + 3 >= len(lines) or lines[cursor + 1] != "        type ipv4_addr" or lines[cursor + 3] != "    }":
            raise FirewallRefused("firewall-nft-owned-file-foreign-content")
        element_match = re.fullmatch(r"        elements = \{ (.*?) \}", lines[cursor + 2])
        if element_match is None:
            raise FirewallRefused("firewall-nft-owned-file-foreign-content")
        resolvers = _canonical_resolvers([part.strip() for part in element_match.group(1).split(",")] if element_match.group(1) else [])
        cursor += 4
    if (cursor + 3 > len(lines) or lines[cursor] != "    chain forward {"
            or lines[cursor + 1] != "        type filter hook forward priority -5; policy accept;"
            or lines[-2] != "    }"):
        raise FirewallRefused("firewall-nft-owned-file-foreign-content")
    rule_lines = lines[cursor + 2:-2]
    rules: list[dict[str, Any]] = []
    mac_pattern = r"([0-9a-f:]{17})"
    ip_pattern = r"([0-9.]+)"
    for line in rule_lines:
        match = re.fullmatch(rf'        ether saddr {mac_pattern} oifname "([A-Za-z0-9_.-]{{1,15}})" drop', line)
        if match:
            mac = canonical_mac(match.group(1))
            if match.group(2) != wan_if:
                raise FirewallRefused("firewall-nft-owned-file-foreign-content")
            rules.append({"mac": mac, "oifname": wan_if})
            continue
        match = re.fullmatch(rf"        ether saddr {mac_pattern} ip saddr {ip_pattern} (udp|tcp) dport 53 ip daddr != {ip_pattern} drop", line)
        if match:
            rules.append({"mac": canonical_mac(match.group(1)), "ip": _admit_private(match.group(2), "firewall-nft-owned-file-invalid"),
                          "protocol": match.group(3), "dport": 53,
                          "router": _admit_private(match.group(4), "firewall-nft-owned-file-invalid")})
            continue
        match = re.fullmatch(rf'        ether saddr {mac_pattern} oifname "([A-Za-z0-9_.-]{{1,15}})" (udp|tcp) dport 853 drop', line)
        if match:
            if match.group(2) != wan_if:
                raise FirewallRefused("firewall-nft-owned-file-foreign-content")
            rules.append({"mac": canonical_mac(match.group(1)), "oifname": wan_if,
                          "protocol": match.group(3), "dport": 853})
            continue
        match = re.fullmatch(rf'        ether saddr {mac_pattern} oifname "([A-Za-z0-9_.-]{{1,15}})" ip daddr @doh_resolvers (tcp|udp) dport 443 drop', line)
        if match:
            if match.group(2) != wan_if:
                raise FirewallRefused("firewall-nft-owned-file-foreign-content")
            rules.append({"mac": canonical_mac(match.group(1)), "oifname": wan_if,
                          "protocol": match.group(3), "dport": 443, "doh": "doh_resolvers"})
            continue
        raise FirewallRefused("firewall-nft-owned-file-foreign-content")
    state = _policy_state(rules, resolvers, signal="firewall-nft-owned-file-invalid", has_set=has_set)
    rendered = _nft_bytes(state.policies, wan_if, state.doh_resolvers, preserve_legacy=True)
    if has_set:
        canonical_line = "        elements = { " + ", ".join(state.doh_resolvers) + " }"
        rendered = rendered.replace(canonical_line.encode("ascii"), lines[3].encode("ascii"), 1)
    if rendered != data:
        raise FirewallRefused("firewall-nft-owned-file-foreign-content")
    return state


def _parse_json_match(match: Any) -> tuple[str, Any]:
    if not isinstance(match, dict) or set(match) != {"left", "right", "op"}:
        raise FirewallRefused("firewall-nft-live-rule-mismatch")
    left, right, op = match["left"], match["right"], match["op"]
    if not isinstance(left, dict) or len(left) != 1:
        raise FirewallRefused("firewall-nft-live-rule-mismatch")
    if "payload" in left:
        payload = left["payload"]
        if not isinstance(payload, dict) or set(payload) != {"protocol", "field"}:
            raise FirewallRefused("firewall-nft-live-rule-mismatch")
        protocol, field = payload["protocol"], payload["field"]
        if protocol == "ether" and field == "saddr" and op == "==" and isinstance(right, str):
            try:
                return "mac", canonical_mac(right)
            except FirewallRefused as exc:
                raise FirewallRefused("firewall-nft-live-rule-mismatch") from exc
        if protocol == "ip" and field == "saddr" and op == "==" and isinstance(right, str):
            return "ip", _admit_private(right, "firewall-nft-live-rule-mismatch")
        if protocol == "ip" and field == "daddr" and op == "!=" and isinstance(right, str):
            return "not-router", _admit_private(right, "firewall-nft-live-rule-mismatch")
        if (protocol == "ip" and field == "daddr" and op in {"in", "=="}
                and (right == "@doh_resolvers" or right == {"set": "doh_resolvers"})):
            return "doh", "doh_resolvers"
        if protocol in {"tcp", "udp"} and field == "dport" and op == "==" and type(right) is int:
            return "transport", (protocol, right)
    if "meta" in left:
        meta = left["meta"]
        if (isinstance(meta, dict) and set(meta) == {"key"} and meta["key"] == "oifname"
                and op == "==" and isinstance(right, str)):
            return "oifname", right
    raise FirewallRefused("firewall-nft-live-rule-mismatch")


def _parse_live_rule(rule: Any, wan_if: str) -> dict[str, Any]:
    if not isinstance(rule, dict) or set(rule) - {"family", "table", "chain", "handle", "expr"}:
        raise FirewallRefused("firewall-nft-live-rule-mismatch")
    if (rule.get("family") != "inet" or rule.get("table") != "caduceus_child_filter"
            or rule.get("chain") != "forward" or not isinstance(rule.get("expr"), list)):
        raise FirewallRefused("firewall-nft-live-rule-mismatch")
    expressions = rule["expr"]
    if not expressions or expressions[-1] != {"drop": None}:
        raise FirewallRefused("firewall-nft-live-rule-mismatch")
    fields: dict[str, Any] = {}
    for statement in expressions[:-1]:
        if not isinstance(statement, dict) or set(statement) != {"match"}:
            raise FirewallRefused("firewall-nft-live-rule-mismatch")
        key, value = _parse_json_match(statement["match"])
        if key == "transport":
            protocol, port = value
            if "protocol" in fields or "dport" in fields:
                raise FirewallRefused("firewall-nft-live-rule-mismatch")
            fields["protocol"], fields["dport"] = protocol, port
        else:
            if key in fields:
                raise FirewallRefused("firewall-nft-live-rule-mismatch")
            fields[key] = value
    if "mac" not in fields:
        raise FirewallRefused("firewall-nft-live-rule-mismatch")
    if set(fields) == {"mac", "oifname"}:
        if fields["oifname"] != wan_if:
            raise FirewallRefused("firewall-nft-live-rule-mismatch")
        return {"mac": fields["mac"], "oifname": wan_if}
    if set(fields) == {"mac", "ip", "protocol", "dport", "not-router"}:
        if fields["dport"] != 53:
            raise FirewallRefused("firewall-nft-live-rule-mismatch")
        return {"mac": fields["mac"], "ip": fields["ip"], "protocol": fields["protocol"],
                "dport": 53, "router": fields["not-router"]}
    if set(fields) == {"mac", "oifname", "protocol", "dport"} and fields["dport"] == 853:
        if fields["oifname"] != wan_if:
            raise FirewallRefused("firewall-nft-live-rule-mismatch")
        return {**fields, "dport": 853}
    if set(fields) == {"mac", "oifname", "protocol", "dport", "doh"} and fields["dport"] == 443:
        if fields["oifname"] != wan_if:
            raise FirewallRefused("firewall-nft-live-rule-mismatch")
        return fields
    raise FirewallRefused("firewall-nft-live-rule-mismatch")


def _json_resolver_elements(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    elements = value if isinstance(value, list) else [value]
    addresses: list[str] = []
    for item in elements:
        if isinstance(item, dict):
            if set(item) == {"elem"} and isinstance(item["elem"], dict) and set(item["elem"]) == {"val"}:
                item = item["elem"]["val"]
            elif set(item) == {"val"}:
                item = item["val"]
            else:
                raise FirewallRefused("firewall-nft-live-readback-invalid")
        if not isinstance(item, str):
            raise FirewallRefused("firewall-nft-live-readback-invalid")
        addresses.append(item)
    try:
        return _canonical_resolvers(addresses)
    except FirewallRefused as exc:
        raise FirewallRefused("firewall-nft-live-readback-invalid") from exc


def _parse_live_nft(text: str, wan_if: str) -> NftState:
    if len(text.encode("utf-8")) > MAX_OUTPUT_BYTES:
        raise FirewallRefused("firewall-nft-live-readback-invalid")
    try:
        document = json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        raise FirewallRefused("firewall-nft-live-readback-invalid") from exc
    if not isinstance(document, dict) or set(document) != {"nftables"} or not isinstance(document["nftables"], list):
        raise FirewallRefused("firewall-nft-live-readback-invalid")
    table_count = chain_count = set_count = metainfo_count = 0
    rules: list[dict[str, Any]] = []
    resolvers: tuple[str, ...] = ()
    for item in document["nftables"]:
        if not isinstance(item, dict) or len(item) != 1:
            raise FirewallRefused("firewall-nft-live-readback-invalid")
        kind, value = next(iter(item.items()))
        if kind == "metainfo":
            metainfo_count += 1
            if (not isinstance(value, dict) or set(value) != {"version", "release_name", "json_schema_version"}
                    or not isinstance(value["version"], str) or not isinstance(value["release_name"], str)
                    or type(value["json_schema_version"]) is not int or value["json_schema_version"] < 1):
                raise FirewallRefused("firewall-nft-live-readback-invalid")
            continue
        if not isinstance(value, dict):
            raise FirewallRefused("firewall-nft-live-readback-invalid")
        if kind == "table":
            table_count += 1
            if (value.get("family") != "inet" or value.get("name") != "caduceus_child_filter"
                    or set(value) - {"family", "name", "handle", "flags"}
                    or ("flags" in value and value["flags"] not in ([], None))):
                raise FirewallRefused("firewall-nft-live-table-mismatch")
        elif kind == "chain":
            chain_count += 1
            if (value.get("family") != "inet" or value.get("table") != "caduceus_child_filter"
                    or value.get("name") != "forward" or value.get("type") != "filter"
                    or value.get("hook") != "forward" or value.get("prio") != -5
                    or value.get("policy") != "accept"
                    or set(value) - {"family", "table", "name", "handle", "type", "hook", "prio", "policy"}):
                raise FirewallRefused("firewall-nft-live-hook-mismatch")
        elif kind == "set":
            set_count += 1
            if (value.get("family") != "inet" or value.get("table") != "caduceus_child_filter"
                    or value.get("name") != "doh_resolvers" or value.get("type") != "ipv4_addr"
                    or set(value) - {"family", "table", "name", "handle", "type", "elem", "flags"}
                    or ("flags" in value and value["flags"] not in ([], None))):
                raise FirewallRefused("firewall-nft-live-set-mismatch")
            resolvers = _json_resolver_elements(value.get("elem"))
        elif kind == "rule":
            rules.append(_parse_live_rule(value, wan_if))
        else:
            raise FirewallRefused("firewall-nft-live-table-mismatch")
    if table_count != 1 or chain_count != 1 or set_count > 1 or metainfo_count > 1:
        raise FirewallRefused("firewall-nft-live-table-mismatch")
    state = _policy_state(rules, resolvers, signal="firewall-nft-live-rule-mismatch", has_set=bool(set_count))
    return state


def _nft_policy_key(policies: dict[str, dict[str, Any]]) -> tuple[tuple[Any, ...], ...]:
    values = []
    for mac, policy in policies.items():
        way = policy.get("way", "allowlist")
        if way == "blocked":
            values.append((mac, way, None, None))
        else:
            values.append((mac, way, policy.get("ip"), policy.get("router"), bool(policy.get("legacy_nft"))))
    return tuple(sorted(values))


def _nft_state_key(state: NftState) -> tuple[Any, ...]:
    return _nft_policy_key(state.policies), tuple(sorted(state.doh_resolvers)), state.has_set


def _expected_live_table(image: FileImage) -> bool:
    return image.exists and not _nft_inert_bytes(image.data)
