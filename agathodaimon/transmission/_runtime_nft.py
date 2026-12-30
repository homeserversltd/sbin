"""Transmission nftables rule matching and reconciliation."""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from typing import Any, Mapping

from agathodaimon._nidus.write import WriteError, write as write_transaction

from ._runtime_core import (
    HOST_VETH,
    _IFACE_RE,
    IP,
    NFT,
    NS_ADDRESS_ONLY,
    NS_VETH,
    run,
    runtime_path,
    SYSCTL,
    TransmissionError,
    VPN_NAMESPACE,
)

_NFT_IGNORED_FIELDS = {"comment", "counter", "handle", "index", "packets", "bytes"}


def _nft_semantic(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _nft_semantic(item) for key, item in value.items()
                if key not in _NFT_IGNORED_FIELDS}
    if isinstance(value, list):
        return [_nft_semantic(item) for item in value]
    return value


def _nft_run(arguments: list[str], step: str, *, namespace: str | None = None,
             input_data: bytes | None = None
             ) -> subprocess.CompletedProcess[bytes]:
    command = [NFT, *arguments]
    if namespace is not None:
        command = [IP, "netns", "exec", namespace, *command]
    return run(command, step=step, input_data=input_data)


def _nft_list(family: str, table: str, chain: str | None, step: str,
              *, namespace: str | None = None
              ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    target = ["-j", "list"]
    target += ["chain", family, table, chain] if chain is not None else ["table", family, table]
    result = _nft_run(target, step, namespace=namespace)
    if result.returncode != 0:
        raise TransmissionError("transmission-firewall-read-failed", step)
    try:
        payload = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-firewall-read-invalid", step) from None
    rows = payload.get("nftables") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise TransmissionError("transmission-firewall-read-invalid", step)
    chain_row = None
    rules = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        candidate = item.get("chain")
        if isinstance(candidate, dict) and candidate.get("family") == family \
                and candidate.get("table") == table:
            if (chain is not None and candidate.get("name") == chain) \
                    or (chain is None and candidate.get("name") == "output"):
                chain_row = candidate
        rule = item.get("rule")
        if isinstance(rule, dict) and rule.get("family") == family \
                and rule.get("table") == table and (chain is None or rule.get("chain") == chain):
            rules.append(rule)
    return chain_row, rules


def _nft_rule_comment(rule: Mapping[str, Any]) -> str | None:
    value = rule.get("comment")
    if isinstance(value, str):
        return value
    expressions = rule.get("expr")
    if isinstance(expressions, list):
        for expression in expressions:
            if isinstance(expression, dict) and isinstance(expression.get("comment"), str):
                return expression["comment"]
    return None


def _nft_left(value: Any) -> Any:
    if isinstance(value, dict):
        if isinstance(value.get("meta"), dict):
            return ("meta", value["meta"].get("key"))
        if isinstance(value.get("payload"), dict):
            payload = value["payload"]
            return ("payload", payload.get("protocol"), payload.get("field"))
        if isinstance(value.get("ct"), dict):
            return ("ct", value["ct"].get("key"))
        operation = value.get("bitwise")
        if isinstance(operation, dict):
            left = operation.get("left", operation.get("arg"))
            if left is None and isinstance(operation.get("op"), dict):
                left = operation["op"].get("left")
            base = _nft_left(left)
            return ("bitwise", operation.get("op"), base,
                    operation.get("right", operation.get("mask")), operation.get("xor", 0))
        binary = value.get("binary", value.get("binop"))
        if isinstance(binary, dict):
            return ("bitwise", binary.get("op"), _nft_left(binary.get("left")),
                    binary.get("right"), 0)
        for operator in ("&",):
            operands = value.get(operator)
            if isinstance(operands, list) and len(operands) == 2:
                return ("bitwise", operator, _nft_left(operands[0]), operands[1], 0)
    return ("unknown-left", json.dumps(_nft_semantic(value), sort_keys=True, separators=(",", ":")))


def _nft_prefix(value: Any) -> tuple[str, str, int] | None:
    if isinstance(value, str):
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        return ("prefix", network.network_address.compressed, network.prefixlen)
    if isinstance(value, dict) and isinstance(value.get("prefix"), dict):
        prefix = value["prefix"]
        try:
            network = ipaddress.ip_network(f"{prefix['addr']}/{prefix['len']}", strict=False)
        except (KeyError, TypeError, ValueError):
            return None
        return ("prefix", network.network_address.compressed, network.prefixlen)
    return None


def _nft_right(value: Any) -> Any:
    prefix = _nft_prefix(value)
    if prefix is not None:
        return prefix
    if isinstance(value, dict):
        if "set" in value:
            raw = value["set"]
            values = raw if isinstance(raw, list) else [raw]
            return ("set", tuple(sorted((_nft_right(item) for item in values), key=repr)))
        if "range" in value and isinstance(value["range"], list):
            return ("range", tuple(_nft_right(item) for item in value["range"]))
        if "concat" in value and isinstance(value["concat"], list):
            return ("concat", tuple(_nft_right(item) for item in value["concat"]))
        return ("object", tuple(sorted((key, _nft_right(item)) for key, item in value.items())))
    if isinstance(value, list):
        return tuple(_nft_right(item) for item in value)
    if isinstance(value, str):
        try:
            if value.startswith("0x"):
                return int(value, 16)
        except ValueError:
            pass
    return value


def _ct_state_names(value: Any) -> tuple[str, ...] | None:
    if isinstance(value, dict) and "set" in value:
        if set(value) != {"set"}:
            return None
        value = value["set"]
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return None
    names: list[str] = []
    for item in value:
        if isinstance(item, str) and item in {"new", "established", "related", "invalid", "untracked"}:
            names.append(item)
        else:
            return None
    return tuple(sorted(names))


def _nft_integer(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        return None
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", value):
            return int(value, 16)
        if re.fullmatch(r"[0-9]+", value):
            return int(value, 10)
    except ValueError:
        return None
    return None


def _ct_state_bitmask(left: Any, operation: Any, right: Any) -> tuple[str, ...] | None:
    if (not isinstance(left, tuple) or len(left) != 5 or left[0] != "bitwise"
            or not isinstance(left[1], str) or left[1] != "&"
            or left[2] != ("ct", "state") or operation != "!="):
        return None
    mask = _nft_integer(left[3])
    xor = _nft_integer(left[4])
    target = _nft_integer(right)
    if mask != 6 or xor != 0 or target != 0:
        return None
    return ("established", "related")


def _nft_meta_protocol(key: str, value: Any) -> Any:
    if key == "l4proto":
        if isinstance(value, str) and value.lower() in {"tcp", "udp"}:
            return value.lower()
        numeric = _nft_integer(value)
        if numeric is not None:
            return {6: "tcp", 17: "udp"}.get(numeric, _nft_right(value))
        return _nft_right(value)
    if key == "nfproto":
        if isinstance(value, str) and value.lower() in {"ipv4", "ipv6"}:
            return value.lower()
        numeric = _nft_integer(value)
        if numeric is not None:
            return {2: "ipv4", 10: "ipv6"}.get(numeric, _nft_right(value))
        return _nft_right(value)
    return _nft_right(value)


def _nft_expression_signature(expression: Any) -> Any:
    if not isinstance(expression, dict) or len(expression) != 1:
        return ("unknown", json.dumps(_nft_semantic(expression), sort_keys=True, separators=(",", ":")))
    name, value = next(iter(expression.items()))
    if name in {"comment", "counter"}:
        return None
    if name in {"accept", "drop", "reject", "masquerade", "return"}:
        return (name, _nft_right(value))
    if name != "match" or not isinstance(value, dict):
        return ("unknown", json.dumps(_nft_semantic(expression), sort_keys=True, separators=(",", ":")))
    left_raw = value.get("left")
    right_raw = value.get("right")
    left = _nft_left(left_raw)
    operation = value.get("op")
    if left == ("ct", "state"):
        states = _ct_state_names(right_raw)
        if states == ("established", "related") and isinstance(operation, str) \
                and operation in {"in", "=="}:
            return ("ct-state", states)
    elif isinstance(left, tuple) and len(left) == 5 and left[0] == "bitwise" \
            and left[2] == ("ct", "state"):
        states = _ct_state_bitmask(left, operation, right_raw)
        if states == ("established", "related"):
            return ("ct-state", states)
    if isinstance(left, tuple) and len(left) == 2 and left[0] == "meta":
        right = _nft_meta_protocol(left[1], right_raw)
    else:
        right = _nft_right(right_raw)
    return ("match", left, operation, right)


def _nft_normalize_signatures(result: list[Any]) -> list[Any]:
    ipv4_payload = any(
        isinstance(item, tuple) and len(item) == 4 and item[0] == "match"
        and isinstance(item[1], tuple) and len(item[1]) == 3
        and item[1][0] == "payload" and item[1][1] == "ip"
        and item[1][2] in {"saddr", "daddr"}
        for item in result
    )
    l4_payloads = {
        item[1][1]
        for item in result
        if isinstance(item, tuple) and len(item) == 4 and item[0] == "match"
        and isinstance(item[1], tuple) and len(item[1]) == 3
        and item[1][0] == "payload" and item[1][1] in {"tcp", "udp"}
        and item[1][2] in {"sport", "dport"}
    }
    normalized = []
    for item in result:
        if (ipv4_payload and isinstance(item, tuple) and len(item) == 4
                and item[0] == "match" and item[1] == ("meta", "nfproto")
                and item[2] == "==" and item[3] == "ipv4"):
            continue
        if (isinstance(item, tuple) and len(item) == 4 and item[0] == "match"
                and item[1] == ("meta", "l4proto") and item[2] == "=="
                and item[3] in l4_payloads):
            continue
        normalized.append(item)
    return normalized


def _nft_semantic_expressions(expressions: Any) -> list[Any]:
    if not isinstance(expressions, list):
        return [("invalid-expressions",)]
    result: list[Any] = []
    for expression in expressions:
        signature = _nft_expression_signature(expression)
        if signature is not None:
            result.append(signature)
    return _nft_normalize_signatures(result)


def _nft_expected_expr(tokens: list[str]) -> list[Any]:
    result: list[Any] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in {"iif", "iifname", "oifname"} and index + 1 < len(tokens):
            negated = tokens[index + 1] == "!="
            index += 2 if negated else 1
            result.append(("match", ("meta", token), "!=" if negated else "==", tokens[index]))
            index += 1
        elif token == "meta" and index + 2 < len(tokens):
            result.append(("match", ("meta", tokens[index + 1]), "==", tokens[index + 2]))
            index += 3
        elif token == "ip" and index + 2 < len(tokens) and tokens[index + 1] in {"saddr", "daddr"}:
            prefix = _nft_prefix(tokens[index + 2])
            if prefix is None:
                raise TransmissionError("transmission-firewall-rule-invalid", "firewall-rule")
            result.append(("match", ("payload", "ip", tokens[index + 1]), "==", prefix))
            index += 3
        elif token in {"tcp", "udp"} and index + 2 < len(tokens) and tokens[index + 1] in {"sport", "dport"}:
            try:
                port = int(tokens[index + 2])
            except ValueError:
                raise TransmissionError("transmission-firewall-rule-invalid", "firewall-rule") from None
            result.append(("match", ("payload", token, tokens[index + 1]), "==", port))
            index += 3
        elif token == "ct" and index + 2 < len(tokens) and tokens[index + 1] == "state":
            states = tuple(sorted(set(tokens[index + 2].split(","))))
            result.append(("ct-state", states))
            index += 3
        elif token in {"accept", "masquerade"}:
            result.append((token, None))
            index += 1
        else:
            raise TransmissionError("transmission-firewall-rule-invalid", "firewall-rule")
    return _nft_normalize_signatures(result)


def _rule_semantically_matches(rule: Mapping[str, Any], expected: list[Any]) -> bool:
    return _nft_semantic_expressions(rule.get("expr")) == expected


_NAMESPACE_OUTPUT_CHAIN = ("inet", "agathodaimon_transmission", "output")
_NAMESPACE_INPUT_CHAIN = (*_NAMESPACE_OUTPUT_CHAIN[:2], "input")
_HOST_FORWARD_CHAIN = ("inet", "filter", "forward")
_HOST_NAT_CHAIN = ("ip", "nat", "postrouting")
_HOST_DROP_IN = "/etc/nftables.d/50-transmission-vpn.nft"
_OUTBOUND_FORWARD_MARKER = "agathodaimon-transmission-outbound-vpn-traffic"
_RETURN_FORWARD_MARKER = "agathodaimon-transmission-vpn-return-traffic"
_NAT_MASQUERADE_MARKER = "agathodaimon-transmission-nat-masquerade-vpn"
_LAN_RPC_MARKER = re.compile(
    r"agathodaimon-transmission-(?:vpn-)?lan-rpc-[1-9][0-9]{0,4}-[A-Za-z0-9_.-]{1,15}"
)


def _owned_host_rule(location: tuple[str, str, str], marker: str | None) -> bool:
    if marker is None:
        return False
    if location == _HOST_FORWARD_CHAIN:
        return marker in {_OUTBOUND_FORWARD_MARKER, _RETURN_FORWARD_MARKER} or bool(_LAN_RPC_MARKER.fullmatch(marker))
    return location == _HOST_NAT_CHAIN and marker == _NAT_MASQUERADE_MARKER


def _nft_rule_line(verb: str, location: tuple[str, str, str], expression: list[str],
                   marker: str | None = None) -> str:
    words = [verb, "rule", *location]
    quote_iface = False
    for token in expression:
        if quote_iface and token != "!=":
            words.append(json.dumps(token))
            quote_iface = False
        else:
            words.append(token)
            quote_iface = quote_iface or token in {"iif", "iifname", "oifname"}
    if marker is not None:
        words.extend(("comment", json.dumps(marker)))
    return " ".join(words)


def _nft_batch(commands: list[str]) -> bytes:
    return ("\n".join(commands) + "\n").encode("utf-8")


def _valid_port(port: Any) -> bool:
    return type(port) is int and 1 <= port <= 65535


def _ensure_namespace_input_rules(rpc_port: int, peer_port: int | None = None) -> None:
    step = "namespace-firewall-input"
    if not _valid_port(rpc_port) or (peer_port is not None and not _valid_port(peer_port)):
        raise TransmissionError("transmission-firewall-port-invalid", step)
    if peer_port == rpc_port:
        raise TransmissionError("transmission-peer-port-conflicts-with-rpc", step)
    desired = [
        ["iif", "lo", "accept"],
        ["ct", "state", "established,related", "accept"],
        ["iifname", NS_VETH, "tcp", "dport", str(rpc_port), "accept"],
    ]
    if peer_port is not None:
        desired.extend(["iifname", "!=", NS_VETH, protocol, "dport", str(peer_port), "accept"]
                       for protocol in ("tcp", "udp"))
    family, table, chain = _NAMESPACE_INPUT_CHAIN
    target = " ".join(_NAMESPACE_INPUT_CHAIN)
    commands = [f"add table {family} {table}",
                f"add chain {target} {{ type filter hook input priority 0; policy drop; }}",
                f"flush chain {target}"]
    commands.extend(_nft_rule_line("add", _NAMESPACE_INPUT_CHAIN, rule) for rule in desired)
    # The policy and every allow rule are replaced in one netlink transaction.
    result = _nft_run(["-f", "-"], step, namespace=VPN_NAMESPACE, input_data=_nft_batch(commands))
    if result.returncode != 0:
        raise TransmissionError("transmission-firewall-rules-replace-failed", step)
    readback = step + "-readback"
    row, rules = _nft_list(family, table, chain, readback, namespace=VPN_NAMESPACE)
    if (row is None or row.get("policy") != "drop" or row.get("type") != "filter"
            or row.get("hook") != "input" or row.get("prio") != 0
            or [_nft_semantic_expressions(item.get("expr")) for item in rules]
            != [_nft_expected_expr(rule) for rule in desired]):
        raise TransmissionError("transmission-firewall-readback-mismatch", readback)


def ensure_namespace_peer_port(rpc_port: int, peer_port: Any) -> None:
    if not _valid_port(peer_port):
        raise TransmissionError("transmission-firewall-port-invalid", "namespace-firewall-input")
    _ensure_namespace_input_rules(rpc_port, peer_port)


def _ensure_namespace_output_rules(endpoint: Mapping[str, Any], provider: str) -> dict[str, Any]:
    address_raw = endpoint.get("address")
    protocol = endpoint.get("protocol")
    port = endpoint.get("port")
    interface = endpoint.get("tunnelInterface")
    if not isinstance(address_raw, str):
        raise TransmissionError("transmission-provider-endpoint-invalid", "provider-endpoint")
    try:
        address = ipaddress.ip_address(address_raw)
    except ValueError:
        raise TransmissionError("transmission-provider-endpoint-invalid", "provider-endpoint") from None
    valid_port = (port is None or (not isinstance(port, bool) and isinstance(port, int)
                                   and 1 <= port <= 65535))
    if (address.version != 4 or protocol not in {"tcp", "udp"} or not valid_port
            or not isinstance(interface, str) or not _IFACE_RE.fullmatch(interface)):
        raise TransmissionError("transmission-provider-endpoint-invalid", "provider-endpoint")

    family, table, chain = _NAMESPACE_OUTPUT_CHAIN
    listed = _nft_run(["-j", "list", "tables"], "namespace-firewall-tables-readback",
                      namespace=VPN_NAMESPACE)
    if listed.returncode != 0:
        raise TransmissionError("transmission-firewall-read-failed", "namespace-firewall-tables-readback")
    try:
        rows = json.loads(listed.stdout.decode("utf-8")).get("nftables")
    except (AttributeError, UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-firewall-read-invalid", "namespace-firewall-tables-readback") from None
    if not isinstance(rows, list):
        raise TransmissionError("transmission-firewall-read-invalid", "namespace-firewall-tables-readback")
    table_exists = any(isinstance(item, dict) and isinstance(item.get("table"), dict)
                       and item["table"].get("family") == family
                       and item["table"].get("name") == table for item in rows)
    if not table_exists:
        created = _nft_run(["add", "table", family, table], "namespace-firewall-table-create",
                           namespace=VPN_NAMESPACE)
        if created.returncode != 0:
            raise TransmissionError("transmission-firewall-table-create-failed", "namespace-firewall-table-create")

    chain_row, _rules = _nft_list(family, table, None, "namespace-firewall-chain-readback",
                                 namespace=VPN_NAMESPACE)
    chain_exists = chain_row is not None and chain_row.get("name") == chain
    if not chain_exists:
        created = _nft_run(["add", "chain", family, table, chain,
                            "{", "type", "filter", "hook", "output", "priority", "0", ";",
                            "policy", "drop", ";", "}"], "namespace-firewall-chain-create",
                           namespace=VPN_NAMESPACE)
        if created.returncode != 0:
            raise TransmissionError("transmission-firewall-chain-create-failed", "namespace-firewall-chain-create")

    # Re-read the table because the table-level list includes every chain. Only
    # the dedicated output chain is normalized; sibling chains are untouched.
    chain_row, _rules = _nft_list(family, table, None, "namespace-firewall-chain-readback",
                                 namespace=VPN_NAMESPACE)
    if chain_row is None or chain_row.get("name") != chain:
        raise TransmissionError("transmission-firewall-chain-readback-failed", "namespace-firewall-chain-readback")
    if (chain_row.get("type") != "filter" or chain_row.get("hook") != "output"
            or chain_row.get("prio", chain_row.get("priority")) not in {0, "0"}):
        raise TransmissionError("transmission-firewall-chain-conflict", "namespace-firewall-chain-readback")
    if chain_row.get("policy") != "drop":
        changed = _nft_run(["chain", family, table, chain,
                            "{", "policy", "drop", ";", "}"], "namespace-firewall-policy-drop",
                           namespace=VPN_NAMESPACE)
        if changed.returncode != 0:
            raise TransmissionError("transmission-firewall-policy-failed", "namespace-firewall-policy-drop")

    endpoint_rule = ["oifname", NS_VETH, "ip", "daddr", address.compressed,
                     "meta", "l4proto", protocol]
    if port is not None:
        endpoint_rule += [protocol, "dport", str(port)]
    endpoint_rule.append("accept")
    desired = [
        (["oifname", "lo", "accept"], "agathodaimon-transmission-output-loopback"),
        (["oifname", interface, "accept"], "agathodaimon-transmission-output-tunnel"),
        (["oifname", NS_VETH, "ct", "state", "established,related", "accept"],
         "agathodaimon-transmission-output-veth-replies"),
        (endpoint_rule, "agathodaimon-transmission-output-provider-endpoint"),
    ]
    expected = [_nft_expected_expr(expression) for expression, _marker in desired]
    chain_row, current_rules = _nft_list(family, table, None,
                                         "namespace-firewall-current-readback",
                                         namespace=VPN_NAMESPACE)
    if chain_row is None or chain_row.get("name") != chain:
        raise TransmissionError("transmission-firewall-chain-readback-failed", "namespace-firewall-current-readback")
    output_rules = [item for item in current_rules if item.get("chain") == chain]
    actual = [_nft_semantic_expressions(item.get("expr")) for item in output_rules]
    markers = [_nft_rule_comment(item) for item in output_rules]
    wanted_markers = [marker for _expression, marker in desired]
    if chain_row.get("policy") != "drop" or actual != expected or markers != wanted_markers:
        commands = [f"flush chain {family} {table} {chain}"]
        commands.extend(_nft_rule_line("add", _NAMESPACE_OUTPUT_CHAIN, expression, marker)
                        for expression, marker in desired)
        replaced = _nft_run(["-f", "-"], "namespace-firewall-rules-replace",
                            namespace=VPN_NAMESPACE, input_data=_nft_batch(commands))
        if replaced.returncode != 0:
            raise TransmissionError("transmission-firewall-rules-replace-failed", "namespace-firewall-rules-replace")

    verified_chain, verified_rules = _nft_list(family, table, None,
                                                "namespace-firewall-final-readback",
                                                namespace=VPN_NAMESPACE)
    output_chain = verified_chain if verified_chain and verified_chain.get("name") == chain else None
    output_rules = [item for item in verified_rules if item.get("chain") == chain]
    actual = [_nft_semantic_expressions(item.get("expr")) for item in output_rules]
    markers = [_nft_rule_comment(item) for item in output_rules]
    if (output_chain is None or output_chain.get("policy") != "drop"
            or output_chain.get("type") != "filter" or output_chain.get("hook") != "output"
            or output_chain.get("prio", output_chain.get("priority")) not in {0, "0"}
            or actual != expected or markers != wanted_markers):
        raise TransmissionError("transmission-firewall-readback-mismatch", "namespace-firewall-final-readback")
    return {"policy": "drop", "chain": chain, "rules": 4,
            "providerEndpoint": {"address": address.compressed, "protocol": protocol, "port": port},
            "provider": provider}


def update_namespace_endpoint(endpoint: Mapping[str, Any], provider: str) -> dict[str, Any]:
    return _ensure_namespace_output_rules(endpoint, provider)


def _enable_host_forwarding() -> None:
    result = run([SYSCTL, "-w", "net.ipv4.ip_forward=1"], step="ip-forward-enable")
    if result.returncode != 0:
        raise TransmissionError("transmission-ip-forward-enable-failed", "ip-forward-enable")
    readback = run([SYSCTL, "-n", "net.ipv4.ip_forward"], step="ip-forward-readback")
    if readback.returncode != 0 or readback.stdout.strip() != b"1":
        raise TransmissionError("transmission-ip-forward-readback-failed", "ip-forward-readback")


def _lan_rpc_interfaces() -> list[str]:
    result = run([IP, "-j", "-4", "addr", "show"], step="lan-interface-readback")
    if result.returncode != 0:
        raise TransmissionError("transmission-lan-interface-unavailable", "lan-interface-readback")
    try:
        rows = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-lan-interface-invalid", "lan-interface-readback") from None
    if not isinstance(rows, list):
        raise TransmissionError("transmission-lan-interface-invalid", "lan-interface-readback")
    interfaces: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = row.get("ifname")
        if not isinstance(name, str) or not _IFACE_RE.fullmatch(name) or name in {"lo", HOST_VETH}:
            continue
        for addr in row.get("addr_info", []):
            if not isinstance(addr, dict) or addr.get("family") != "inet" or addr.get("scope") != "global":
                continue
            local = addr.get("local")
            try:
                address = ipaddress.ip_address(local)
            except (ValueError, TypeError):
                continue
            if isinstance(address, ipaddress.IPv4Address) and address.is_private:
                interfaces.add(name)
                break
    if not interfaces:
        raise TransmissionError("transmission-lan-interface-unavailable", "lan-interface-readback")
    return sorted(interfaces)


def ensure_host_rules(wan: str, rpc_port: int) -> list[str]:
    step = "host-firewall-rules"
    if not _valid_port(rpc_port):
        raise TransmissionError("transmission-firewall-port-invalid", step)
    interfaces = _lan_rpc_interfaces()
    desired = {
        _HOST_FORWARD_CHAIN: {
            _OUTBOUND_FORWARD_MARKER: ["iifname", HOST_VETH, "oifname", wan,
                                       "ip", "saddr", "192.168.2.0/24", "accept"],
            _RETURN_FORWARD_MARKER: ["iifname", wan, "oifname", HOST_VETH, "ip", "daddr", "192.168.2.0/24",
                                     "ct", "state", "established,related", "accept"],
        },
        _HOST_NAT_CHAIN: {
            _NAT_MASQUERADE_MARKER: ["ip", "saddr", "192.168.2.0/24", "oifname", wan, "masquerade"],
        },
    }
    for interface in interfaces:
        forward = desired[_HOST_FORWARD_CHAIN]
        forward[f"agathodaimon-transmission-lan-rpc-{rpc_port}-{interface}"] = [
            "iifname", interface, "oifname", HOST_VETH, "ip", "daddr", NS_ADDRESS_ONLY,
            "tcp", "dport", str(rpc_port), "accept"]
        forward[f"agathodaimon-transmission-vpn-lan-rpc-{rpc_port}-{interface}"] = [
            "iifname", HOST_VETH, "oifname", interface, "ip", "saddr", NS_ADDRESS_ONLY,
            "tcp", "sport", str(rpc_port), "ct", "state", "established,related", "accept"]
    # Use the same commands for immediate application and for a firewall reload.
    # Insert, rather than append, to retain precedence over terminal drops.
    rules = [_nft_rule_line("insert", location, expression, marker)
             for location, entries in desired.items() for marker, expression in entries.items()]

    def owned_rows():
        owned = []
        for location in desired:
            _chain, rows = _nft_list(*location, step + "-readback")
            for row in rows:
                marker = _nft_rule_comment(row)
                if _owned_host_rule(location, marker):
                    owned.append((location, marker, row))
        return owned

    def matches(owned):
        if len(owned) != len(rules):
            return False
        seen = set()
        for location, marker, row in owned:
            expression = desired[location].get(marker)
            if expression is None or (location, marker) in seen or not _rule_semantically_matches(row, _nft_expected_expr(expression)):
                return False
            seen.add((location, marker))
        return True

    def reconcile():
        owned = owned_rows()
        if matches(owned):
            return
        commands = []
        for location, _marker, row in owned:
            handle = row.get("handle")
            if type(handle) is not int or handle <= 0:
                raise TransmissionError("transmission-firewall-owned-rule-unreadable", step)
            commands.append(f"delete rule {' '.join(location)} handle {handle}")
        result = _nft_run(["-f", "-"], step, input_data=_nft_batch(commands + rules))
        if result.returncode != 0:
            raise TransmissionError("transmission-firewall-rule-failed", step)
        if not matches(owned_rows()):
            raise TransmissionError("transmission-firewall-rule-readback-failed", step)

    _enable_host_forwarding()
    path = runtime_path(_HOST_DROP_IN)
    try:
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        write_transaction([{"path": path, "candidate": _nft_batch(rules), "mode": 0o644}], readback=reconcile)
    except WriteError as error:
        if error.restore_errors:
            raise TransmissionError("transmission-firewall-drop-in-rollback-failed", step) from error
        if isinstance(error.cause, TransmissionError):
            raise error.cause from error
        raise TransmissionError("transmission-firewall-drop-in-write-failed", step) from error
    except OSError as error:
        raise TransmissionError("transmission-firewall-drop-in-write-failed", step) from error
    return interfaces


def remove_host_rules_drop_in() -> None:
    runtime_path(_HOST_DROP_IN).unlink(missing_ok=True)
