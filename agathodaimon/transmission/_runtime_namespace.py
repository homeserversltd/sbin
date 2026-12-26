"""VPN namespace setup, observation, and teardown."""
from __future__ import annotations

import json
import os
import stat
import subprocess
from typing import Any, Mapping

from agathodaimon._nidus.run import run as nidus_run

from ._runtime_core import (
    command_argv,
    DNS_PATH,
    HOST_ADDRESS,
    HOST_VETH,
    _IFACE_RE,
    IP,
    NFT,
    NS_ADDRESS,
    NS_GATEWAY,
    NS_VETH,
    _open_absolute_dir,
    _OPENVPN_RUN_FILE,
    read_regular,
    run,
    runtime_path,
    _scratch_root,
    STATE_DIR,
    TransmissionError,
    VPN_NAMESPACE,
    write_atomic,
)
from ._runtime_provider import provider_face
from ._runtime_nft import (
    _enable_host_forwarding_and_nat,
    _ensure_namespace_output_rules,
    ensure_rpc_lan_rules,
    _LAN_RPC_MARKER,
    _NAMESPACE_OUTPUT_CHAIN,
    _NAT_MASQUERADE_MARKER,
    _nft_rule_comment,
    _OUTBOUND_FORWARD_MARKER,
    _RETURN_FORWARD_MARKER,
)

def namespace_names() -> list[str]:
    result = run([IP, "-j", "netns", "list"], step="namespace-readback")
    if result.returncode != 0:
        raise TransmissionError("transmission-namespace-read-failed", "namespace-readback")
    if not result.stdout.strip():
        # iproute2 reports a successful empty namespace set as an empty byte
        # string on this Hermes image (not JSON []); malformed nonempty output
        # remains a refusal below.
        return []
    try:
        rows = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-namespace-read-invalid", "namespace-readback") from None
    if not isinstance(rows, list):
        raise TransmissionError("transmission-namespace-read-invalid", "namespace-readback")
    names = []
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get("name"), str):
            names.append(row["name"])
    return names


def _link_data(namespace: str | None, interface: str) -> list[dict[str, Any]] | None:
    if not _IFACE_RE.fullmatch(interface):
        raise TransmissionError("transmission-interface-invalid", "interface-readback")
    command = [IP]
    if namespace is not None:
        command += ["-j", "-n", namespace, "link", "show", "dev", interface]
    else:
        command += ["-j", "link", "show", "dev", interface]
    result = run(command, step="interface-readback")
    if result.returncode != 0:
        return None
    try:
        value = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-interface-read-invalid", "interface-readback") from None
    if not isinstance(value, list):
        raise TransmissionError("transmission-interface-read-invalid", "interface-readback")
    return [item for item in value if isinstance(item, dict)]


def link_up(namespace: str | None, interface: str) -> bool:
    rows = _link_data(namespace, interface)
    if not rows:
        return False
    flags = rows[0].get("flags", [])
    if isinstance(flags, str):
        flags = flags.strip("<>").split(",")
    return isinstance(flags, list) and "UP" in flags


def _ipv4_addresses(namespace: str | None, interface: str) -> set[str]:
    command = [IP]
    if namespace is not None:
        command += ["-j", "-n", namespace, "-4", "addr", "show", "dev", interface]
    else:
        command += ["-j", "-4", "addr", "show", "dev", interface]
    result = run(command, step="address-readback")
    if result.returncode != 0:
        return set()
    try:
        rows = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-address-read-invalid", "address-readback") from None
    addresses: set[str] = set()
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            for info in row.get("addr_info", []):
                if isinstance(info, dict) and isinstance(info.get("local"), str):
                    addresses.add(info["local"] + "/" + str(info.get("prefixlen", "")))
    return addresses


def _ensure_command(argv: list[str], step: str) -> None:
    result = run(argv, step=step)
    if result.returncode != 0:
        raise TransmissionError("transmission-network-command-failed", step)


def _read_route_device() -> str:
    result = run([IP, "-4", "route", "get", "1.1.1.1"], step="wan-interface-readback")
    if result.returncode != 0:
        raise TransmissionError("transmission-wan-interface-unavailable", "wan-interface-readback")
    try:
        fields = result.stdout.decode("utf-8").split()
        dev = fields[fields.index("dev") + 1]
    except (UnicodeError, ValueError, IndexError):
        raise TransmissionError("transmission-wan-interface-invalid", "wan-interface-readback") from None
    if not _IFACE_RE.fullmatch(dev) or dev in {HOST_VETH, "lo"}:
        raise TransmissionError("transmission-wan-interface-invalid", "wan-interface-readback")
    return dev


def _namespace_cleanup_probes(failures: list[dict[str, Any]]):
    def fail(step: str, cause: str = "failed", **facts: Any) -> None:
        failures.append({"step": step, "signal": f"transmission-{step}-{cause}", **facts})

    def command(step: str, *argv: str, **facts: Any) -> str | None:
        try:
            result = nidus_run(command_argv(argv), timeout=5)
        except subprocess.TimeoutExpired:
            fail(step, "timeout", **facts)
        except UnicodeError:
            fail(step, "invalid-output", **facts)
        except (OSError, TransmissionError):
            fail(step, "unavailable", **facts)
        else:
            if result.returncode == 0:
                return result.stdout
            fail(step, returnCode=result.returncode, **facts)
        return None

    def rows(step: str, *argv: str, key: str | None = None,
             allow_empty: bool = False) -> list[dict[str, Any]] | None:
        raw = command(step, *argv)
        if raw is None:
            return None
        try:
            # iproute2 may print nothing for an empty namespace inventory.
            data = [] if allow_empty and not raw.strip() else json.loads(raw)
        except json.JSONDecodeError:
            data = None
        if key is not None and isinstance(data, dict):
            data = data.get(key)
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            fail(step, "invalid-output")
            return None
        return data

    def present(step: str, argv: tuple[str, ...], key: str, name: str) -> bool | None:
        items = rows(step, *argv, allow_empty=(key == "name"))
        if items is None:
            return None
        if any(not isinstance(row.get(key), str) for row in items):
            fail(step, "invalid-output")
            return None
        return any(row[key] == name for row in items)

    return fail, command, rows, present


def close_namespace_output(failures: list[dict[str, Any]], *,
                           preflight_step: str = "namespace-output-close-preflight",
                           flush_step: str = "namespace-output-close") -> tuple[bool | None, int | None]:
    """Close and verify the VPN namespace's output chain before removing routes or links."""
    fail, command, rows, present = _namespace_cleanup_probes(failures)
    namespace_before = present(preflight_step, (IP, "-j", "netns", "list"), "name", VPN_NAMESPACE)
    output_rules_after_flush = None
    if namespace_before is not False:
        family, table, chain = _NAMESPACE_OUTPUT_CHAIN
        target = " ".join(_NAMESPACE_OUTPUT_CHAIN)
        nft_inside = (IP, "netns", "exec", VPN_NAMESPACE, NFT)
        # One nft transaction: even if setup left the chain missing or with the
        # wrong policy, never expose an empty chain with policy accept.
        close_output = (f"add table {family} {table}; add chain {target} "
                        "{ type filter hook output priority 0; policy drop; }; "
                        f"flush chain {target}")
        if command(flush_step, *nft_inside, close_output) is not None:
            step = f"{flush_step}-readback"
            nft_rows = rows(step, *nft_inside, "-j", "list", "chain", family, table, chain, key="nftables")
            if nft_rows is not None:
                output_rules_after_flush = sum("rule" in row for row in nft_rows)
                closed = any(isinstance(item := row.get("chain"), dict)
                             and (item.get("family"), item.get("table"), item.get("name"))
                             == _NAMESPACE_OUTPUT_CHAIN
                             and item.get("type") == "filter" and item.get("hook") == "output"
                             and item.get("policy") == "drop" for row in nft_rows)
                if not closed or output_rules_after_flush:
                    fail(step, "mismatch")
    return namespace_before, output_rules_after_flush


def teardown_namespace() -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Fail closed, remove the hold's network and run files, and read back once."""
    failures: list[dict[str, Any]] = []
    fail, command, rows, present = _namespace_cleanup_probes(failures)
    netns_list = (IP, "-j", "netns", "list")
    link_list = (IP, "-j", "link", "show")
    namespace_before, output_rules_after_flush = close_namespace_output(
        failures, preflight_step="namespace-teardown-preflight", flush_step="namespace-output-flush")

    # List, never flush, the host ruleset. Only these marker/chain pairs belong to us.
    host_rows = rows("host-rules-teardown-readback", NFT, "-j", "-a", "list", "ruleset", key="nftables")
    forward_chain = ("inet", "filter", "forward")
    nat_chain = ("ip", "nat", "postrouting")
    for row in host_rows or []:
        rule = row.get("rule")
        if not isinstance(rule, dict):
            continue
        location = (rule.get("family"), rule.get("table"), rule.get("chain"))
        marker = _nft_rule_comment(rule)
        if location == forward_chain and marker is not None and (
                marker in {_OUTBOUND_FORWARD_MARKER, _RETURN_FORWARD_MARKER} or _LAN_RPC_MARKER.fullmatch(marker)):
            owned_chain = forward_chain
        elif location == nat_chain and marker == _NAT_MASQUERADE_MARKER:
            owned_chain = nat_chain
        else:
            continue
        handle = rule.get("handle")
        if type(handle) is not int or handle <= 0:
            fail("host-rule-delete", "handle-invalid", marker=marker)
            continue
        command("host-rule-delete", NFT, "delete", "rule", *owned_chain, "handle", str(handle),
                marker=marker, handle=handle)

    if present("veth-teardown-preflight", link_list, "ifname", HOST_VETH) is not False:
        command("veth-delete", IP, "link", "del", HOST_VETH)
    if namespace_before is not False:
        command("namespace-delete", IP, "netns", "del", VPN_NAMESPACE)

    removed_paths: list[str] = []
    run_dir = f"{STATE_DIR}/pia"
    step = "tunnel-run-file-sweep"
    try:
        fd = _open_absolute_dir(run_dir)
        try:
            for name in sorted(os.listdir(fd)):
                if not _OPENVPN_RUN_FILE.fullmatch(name):
                    continue
                path = f"{run_dir}/{name}"
                try:
                    if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                        fail(step, "not-regular", path=path)
                        continue
                    os.unlink(name, dir_fd=fd)
                except FileNotFoundError:
                    continue
                except OSError:
                    fail(step, path=path)
                else:
                    removed_paths.append(path)
        finally:
            os.close(fd)
    except FileNotFoundError:
        pass
    except (OSError, TransmissionError):
        fail(step, path=run_dir)

    host_veth = present("veth-teardown-readback", link_list, "ifname", HOST_VETH)
    if host_veth is True:
        fail("veth-teardown-readback", "still-present")
    namespace = present("namespace-teardown-readback", netns_list, "name", VPN_NAMESPACE)
    pidless = None
    if namespace is True:
        fail("namespace-teardown-readback", "still-present")
        # Observe once; the dependent daemon exits after the hold, not before it.
        pids = command("namespace-pid-readback", IP, "netns", "pids", VPN_NAMESPACE)
        if pids is not None:
            pidless = not pids.strip()
    return {"namespacePresent": namespace, "namespacePidless": pidless,
            "hostVethPresent": host_veth, "outputRulesAfterFlush": output_rules_after_flush,
            "removedRunFiles": removed_paths}, failures


def _ensure_namespace(provider: str, rpc_port: int,
                      options: Mapping[str, Any]) -> dict[str, Any]:
    if os.geteuid() != 0 and _scratch_root() is None:
        raise TransmissionError("transmission-root-required", "namespace")
    face = provider_face(provider)
    endpoint = face.prepare_endpoint(options)
    if not isinstance(endpoint, Mapping):
        raise TransmissionError("transmission-provider-endpoint-invalid", "provider-endpoint")
    dns_server = face.dns_server(options.get("dns"))
    if not isinstance(dns_server, str):
        raise TransmissionError("transmission-provider-dns-invalid", "namespace-dns")
    names = namespace_names()
    namespace_created = VPN_NAMESPACE not in names
    if namespace_created:
        _ensure_command([IP, "netns", "add", VPN_NAMESPACE], "namespace-create")
        if VPN_NAMESPACE not in namespace_names():
            raise TransmissionError("transmission-namespace-readback-failed", "namespace")
    host_link = _link_data(None, HOST_VETH)
    namespace_link = _link_data(VPN_NAMESPACE, NS_VETH)
    veth_created = False
    if not host_link:
        if namespace_link:
            raise TransmissionError("transmission-veth-state-conflict", "namespace")
        _ensure_command([IP, "link", "add", HOST_VETH, "type", "veth", "peer", "name", NS_VETH], "veth-create")
        _ensure_command([IP, "link", "set", NS_VETH, "netns", VPN_NAMESPACE], "veth-namespace-attach")
        veth_created = True
        host_link = _link_data(None, HOST_VETH)
        namespace_link = _link_data(VPN_NAMESPACE, NS_VETH)
    if not host_link or not namespace_link:
        raise TransmissionError("transmission-veth-readback-failed", "namespace")
    expected_host = HOST_ADDRESS
    expected_ns = NS_ADDRESS
    host_addresses = _ipv4_addresses(None, HOST_VETH)
    ns_addresses = _ipv4_addresses(VPN_NAMESPACE, NS_VETH)
    if expected_host not in host_addresses:
        _ensure_command([IP, "addr", "add", expected_host, "dev", HOST_VETH], "host-veth-address")
    if expected_ns not in ns_addresses:
        _ensure_command([IP, "-n", VPN_NAMESPACE, "addr", "add", expected_ns, "dev", NS_VETH], "namespace-veth-address")
    _ensure_command([IP, "link", "set", HOST_VETH, "up"], "host-veth-up")
    _ensure_command([IP, "-n", VPN_NAMESPACE, "link", "set", "lo", "up"], "namespace-loopback-up")
    _ensure_command([IP, "-n", VPN_NAMESPACE, "link", "set", NS_VETH, "up"], "namespace-veth-up")
    _ensure_command([IP, "-n", VPN_NAMESPACE, "route", "replace", "default", "via", NS_GATEWAY, "dev", NS_VETH], "namespace-default-route")
    dns = runtime_path(DNS_PATH)
    os.makedirs(dns.parent, mode=0o755, exist_ok=True)
    try:
        content, _metadata = read_regular(DNS_PATH, 4096)
    except FileNotFoundError:
        content = b""
    except OSError:
        raise TransmissionError("transmission-dns-config-unreadable", "namespace") from None
    wanted_dns = f"nameserver {dns_server}\n".encode("ascii")
    if content != wanted_dns:
        write_atomic(DNS_PATH, wanted_dns, 0o644)
    wan = _read_route_device()
    _enable_host_forwarding_and_nat(wan)
    lan_interfaces = ensure_rpc_lan_rules(rpc_port)
    namespace_firewall = _ensure_namespace_output_rules(endpoint, provider)
    final = {
        "namespace": VPN_NAMESPACE in namespace_names(),
        "hostVethUp": link_up(None, HOST_VETH),
        "namespaceVethUp": link_up(VPN_NAMESPACE, NS_VETH),
        "hostAddress": expected_host in _ipv4_addresses(None, HOST_VETH),
        "namespaceAddress": expected_ns in _ipv4_addresses(VPN_NAMESPACE, NS_VETH),
        "defaultRouteVia": _namespace_default_route(),
        "resolvConf": _read_dns_config(dns_server),
        "wanInterface": wan,
        "ipForward": True,
        "rpcPort": rpc_port,
        "lanInterfaces": lan_interfaces,
        "namespaceFirewall": namespace_firewall,
        "providerEndpoint": {
            "regionId": endpoint.get("regionId"),
            "source": endpoint.get("endpointSource"),
            "diagnostic": endpoint.get("endpointDiagnostic"),
        },
    }
    if (not all(final[key] is True for key in
                ("namespace", "hostVethUp", "namespaceVethUp", "hostAddress",
                 "namespaceAddress", "ipForward"))
            or final["defaultRouteVia"] is not True or final["resolvConf"] is not True
            or not isinstance(final["rpcPort"], int)
            or not isinstance(final["lanInterfaces"], list)
            or final["namespaceFirewall"].get("policy") != "drop"):
        raise TransmissionError("transmission-namespace-readback-mismatch", "namespace")
    return {"observed": {"namespacePresent": not namespace_created, "hostVethPresent": not veth_created},
            "could-change": ["vpn namespace", "veth0/veth1 addresses and link state", "namespace default route", "resolv.conf", "ip_forward", "narrow VPN forwarding/NAT rules"],
            "attempt": "ensure exact vpn namespace plumbing and routes",
            "finalState": final}


def _namespace_default_route() -> bool:
    result = run([IP, "-j", "-n", VPN_NAMESPACE, "-4", "route", "show", "default"],
                 step="namespace-route-readback")
    if result.returncode != 0:
        return False
    try:
        rows = json.loads(result.stdout.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        raise TransmissionError("transmission-route-read-invalid", "namespace-route-readback") from None
    if not isinstance(rows, list):
        raise TransmissionError("transmission-route-read-invalid", "namespace-route-readback")
    return any(isinstance(row, dict)
               and row.get("dst") in {"default", None}
               and row.get("gateway") == NS_GATEWAY
               and row.get("dev") == NS_VETH for row in rows)


def _read_dns_config(dns_server: str = "1.1.1.1") -> bool:
    try:
        content, _metadata = read_regular(DNS_PATH, 4096)
    except OSError:
        return False
    return content == f"nameserver {dns_server}\n".encode("ascii")


def ensure_namespace(provider: str, rpc_port: int,
                     options: Mapping[str, Any]) -> dict[str, Any]:
    before_names: set[str] = set()
    before_host = False
    try:
        before_names = set(namespace_names())
        before_host = bool(_link_data(None, HOST_VETH))
    except TransmissionError:
        # The owned-attempt report below will carry any follow-up read failure.
        pass
    try:
        return _ensure_namespace(provider, rpc_port, options)
    except Exception as failure:
        final_names: set[str] = set()
        final_host = False
        final_ns = False
        try:
            final_names = set(namespace_names())
            final_host = bool(_link_data(None, HOST_VETH))
            final_ns = VPN_NAMESPACE in final_names and bool(_link_data(VPN_NAMESPACE, NS_VETH))
        except Exception:
            pass
        owned = []
        if VPN_NAMESPACE not in before_names and VPN_NAMESPACE in final_names:
            owned.append("vpn namespace created by this attempted bring-up; preserved")
        if not before_host and final_host:
            owned.append("veth0/veth1 pair created by this attempted bring-up; preserved")
        detail = {
            "observedBefore": {"namespacePresent": VPN_NAMESPACE in before_names,
                               "hostVethPresent": before_host},
            "attempt": "ensure vpn plumbing, portal LAN access, provider endpoint, and namespace output kill-switch",
            "provider": provider,
            "rpcPort": rpc_port,
            "preservedOwnedResources": owned,
            "finalState": {"namespacePresent": VPN_NAMESPACE in final_names,
                           "hostVethPresent": final_host,
                           "namespaceVethPresent": final_ns},
        }
        if isinstance(failure, TransmissionError):
            failure.detail.update({"namespaceAttempt": detail})
            raise
        raise TransmissionError("transmission-namespace-setup-failed", "namespace",
                                {"namespaceAttempt": detail}) from None
