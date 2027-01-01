from __future__ import annotations

import grp
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Sequence
from urllib.error import HTTPError, URLError
from urllib.request import Request as UrlRequest, urlopen


from agathodaimon import _deed, _load_trace
from agathodaimon._nidus import unit
from agathodaimon.lib.identity_lock import identity_locked
from agathodaimon._nidus.path import appliance_runtime_path
from agathodaimon._nidus.refusal import Refusal
from agathodaimon._nidus.run import run
from agathodaimon._nidus.write import WriteError, write
from agathodaimon.lib.firewall_held.index import held_macs
from agathodaimon._nidus.receipt_fields import nullable_signal


class DhcpError(Refusal):
    """A bounded, operator-readable DHCP actuator failure."""


CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
MAC = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
KEA_EXECUTABLE_UNAVAILABLE = "kea-executable-unavailable"


def resolve_kea_executable(name: str) -> str:
    """Resolve a Kea binary without mutating PATH or trusting a bare argv."""
    resolved = shutil.which(name)
    if resolved:
        return resolved
    fallback = Path("/usr/sbin") / name
    if fallback.is_file() and os.access(fallback, os.X_OK):
        return str(fallback)
    raise DhcpError(f"{KEA_EXECUTABLE_UNAVAILABLE}:{name}")


def normalize_mac(value: str) -> str:
    """Return the single MAC spelling used by every read projection."""
    mac = value.strip().lower().replace("-", ":")
    if not MAC.fullmatch(mac):
        raise DhcpError(f"invalid MAC address: {value}")
    return mac


class DhcpManager:
    """Read and mutate Kea DHCP state through the preserved atomic updater."""

    CONFIG_PATH = Path("/etc/kea/kea-dhcp4.conf")
    LEASES_PATH = "/api/v1/network/kea-dhcp/list-the-dhcp-leases-from-the-kea-lease-file"
    SERVICE = "kea-dhcp4-server"

    def __init__(
        self,
        config_path: str | Path | None = None,
        *,
        command_runner: CommandRunner | None = None,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.config_path = Path(config_path or os.environ.get("CADUCEUS_DHCP_CONFIG", self.CONFIG_PATH))
        override = os.environ.get("CADUCEUS_APPLIANCE_CONFIG")
        self.appliance_config_path = Path(override) if override is not None else appliance_runtime_path("config")
        self._command_runner = command_runner or self._run
        self._now = now
        self.changed = False
        self.mutation_performed = False

    @staticmethod
    def _run(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return run(command)

    def _command(self, command: Sequence[str], *, required: bool = True) -> subprocess.CompletedProcess[str]:
        try:
            result = self._command_runner(command)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise DhcpError(f"command failed: {' '.join(command)}: {exc}") from exc
        if required and result.returncode != 0:
            detail = (result.stderr or result.stdout).strip() or f"exit {result.returncode}"
            raise DhcpError(f"command failed: {' '.join(command)}: {detail}")
        return result

    def get_service_status(self) -> dict[str, Any]:
        active_result = unit.is_active(self.SERVICE, runner=lambda command: self._command(command, required=False))
        details_result = unit.status(self.SERVICE, runner=lambda command: self._command(command, required=False))
        active = active_result.returncode == 0 and active_result.stdout.strip() == "active"
        return {
            "active": active,
            "status": "active" if active else "inactive",
            "details": (details_result.stdout + details_result.stderr).strip(),
        }

    def status(self) -> dict[str, Any]:
        """Read service and configuration validity without changing either."""
        config_valid = self.validate_config()
        service = self.get_service_status()
        return {
            "service": {"name": self.SERVICE, "active": service["active"], "status": service["status"]},
            "config_valid": config_valid,
            "details": service["details"],
        }

    def get_config(self) -> dict[str, Any]:
        """Read and parse the DHCP configuration under one optional staff span."""
        with _load_trace.span(
            "agathodaimon.network.dhcp.configuration_read",
            road="local-file",
            source_state="kea-configuration",
        ):
            return self._read_config()

    def _read_config(self) -> dict[str, Any]:
        try:
            raw = self.config_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise DhcpError(f"failed to read config {self.config_path}: {exc}") from exc
        start, end = raw.find("{"), raw.rfind("}")
        if start < 0 or end <= start:
            raise DhcpError("no JSON object found in DHCP config")
        try:
            value = json.loads(raw[start : end + 1])
        except json.JSONDecodeError as exc:
            raise DhcpError(f"invalid JSON in DHCP config: {exc}") from exc
        if not self._validate_config_structure(value):
            raise DhcpError("invalid DHCP configuration structure")
        return value

    @staticmethod
    def _validate_config_structure(config: Any) -> bool:
        return (
            isinstance(config, dict)
            and isinstance(config.get("Dhcp4"), dict)
            and isinstance(config["Dhcp4"].get("subnet4"), list)
        )

    @identity_locked
    def update_config(self, config: dict[str, Any]) -> dict[str, Any]:
        ok = False
        try:
            if not self._validate_config_structure(config):
                raise DhcpError("invalid DHCP configuration structure")
            payload = (json.dumps(config, indent=4) + "\n").encode("utf-8")

            def check() -> None:
                fd, name = tempfile.mkstemp(prefix=".kea-candidate-", dir=self.config_path.parent)
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(payload)
                        handle.flush()
                        os.fchown(handle.fileno(), pwd.getpwnam("_kea").pw_uid, grp.getgrnam("_kea").gr_gid)
                        os.fchmod(handle.fileno(), 0o640)
                        os.fsync(handle.fileno())
                    self._command(["sudo", "-u", "_kea", "/usr/sbin/kea-dhcp4", "-t", name])
                finally:
                    Path(name).unlink(missing_ok=True)

            def verify() -> None:
                self._command(["sudo", "-u", "_kea", "/usr/sbin/kea-dhcp4", "-t", str(self.config_path)])

            def reload() -> None:
                def service_state() -> tuple[int, str]:
                    result = unit.is_active(
                        self.SERVICE, runner=lambda command: self._command(command, required=False),
                    )
                    return result.returncode, result.stdout.strip()

                code, state = service_state()
                if (code, state) == (0, "active"):
                    unit.systemctl(
                        "kill", "--signal=HUP", "--kill-who=main", self.SERVICE, runner=self._command,
                    )
                elif code == 3 and state in {"inactive", "failed"}:
                    try:
                        unit.systemctl(
                            "reset-failed", self.SERVICE,
                            runner=lambda command: self._command(command, required=False),
                        )
                    except DhcpError:
                        pass
                    unit.restart(self.SERVICE, runner=self._command)
                else:
                    raise DhcpError(f"cannot determine Kea DHCP service state: {state or 'no output'} (exit {code})")
                time.sleep(1)
                if service_state() != (0, "active"):
                    raise DhcpError("Kea DHCP service is not active after configuration reload")

            def readback() -> None:
                if self.get_config() != config:
                    raise DhcpError("dhcp-readback-mismatch")

            try:
                parts = write([{"path": self.config_path, "candidate": payload, "mode": 0o640,
                        "owner": ("_kea", "_kea")}], check=check, verify=verify,
                      reload=reload, readback=readback)
                self.changed = parts["changed"]
                self.mutation_performed = parts["changed"]
            except WriteError as exc:
                self.mutation_performed = any(row.get("before") != row.get("after") for row in exc.parts["observed"])
                raise DhcpError(str(exc)) from exc
            result = self.get_config()
            ok = True
            return result
        finally:
            _deed.send("sbin", "update-kea-dhcp", ok, target="kea-dhcp")

    def validate_config(self) -> bool:
        executable = resolve_kea_executable("kea-dhcp4")
        return self._command([executable, "-t", str(self.config_path)], required=False).returncode == 0

    def _subnets(self, config: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        value = (config or self.get_config())["Dhcp4"]["subnet4"]
        return [item for item in value if isinstance(item, dict)]

    def get_reservations(self) -> list[dict[str, Any]]:
        return [
            {
                "hw-address": str(item.get("hw-address", "")),
                "ip-address": str(item.get("ip-address", "")),
                "hostname": str(item.get("hostname", "")),
            }
            for subnet in self._subnets()
            for item in subnet.get("reservations", [])
            if isinstance(item, dict)
        ]

    def reservations(self) -> list[dict[str, str]]:
        """Project declared reservations with normalized MACs and provenance."""
        values: list[dict[str, str]] = []
        for reservation in self.get_reservations():
            try:
                mac = normalize_mac(reservation["hw-address"])
            except DhcpError:
                continue
            values.append({"mac": mac, "ip": reservation["ip-address"], "hostname": reservation["hostname"], "provenance": "declared"})
        return sorted(values, key=lambda item: (item["mac"], item["ip"]))

    @staticmethod
    def _validate_mac_address(mac: str) -> bool:
        return bool(re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}", mac or ""))

    @staticmethod
    def _validate_ip_address(ip: str) -> bool:
        try:
            return isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)
        except ValueError:
            return False

    @staticmethod
    def _ip_to_int(ip: str) -> int | None:
        try:
            return int(ipaddress.IPv4Address(ip))
        except ValueError:
            return None

    def _get_pool_range(self) -> tuple[str | None, str | None]:
        subnets = self._subnets()
        pools = subnets[0].get("pools", []) if subnets else []
        pool = pools[0].get("pool", "") if pools and isinstance(pools[0], dict) else ""
        if " - " not in pool:
            return None, None
        start, end = (part.strip() for part in pool.split(" - ", 1))
        return (start, end) if self._validate_ip_address(start) and self._validate_ip_address(end) else (None, None)

    def _get_reserved_range(self) -> tuple[str, str]:
        subnets = self._subnets()
        if not subnets:
            return "192.168.123.2", "192.168.123.49"
        network = ipaddress.IPv4Network(str(subnets[0].get("subnet", "192.168.123.0/24")), strict=False)
        boundary = self.get_current_boundary()
        end = min(int(network.broadcast_address) - 1, int(network.network_address) + boundary + 1)
        return str(network.network_address + 2), str(ipaddress.IPv4Address(end))

    def _validate_ip_in_pool(self, ip: str) -> bool:
        value = self._ip_to_int(ip)
        start, end = self._get_pool_range()
        return value is not None and start is not None and end is not None and int(ipaddress.IPv4Address(start)) <= value <= int(ipaddress.IPv4Address(end))

    def _validate_ip_in_reserved_range(self, ip: str) -> bool:
        start, end = self._get_reserved_range()
        return self.address_in_range(ip, start, end)

    @staticmethod
    def address_in_range(ip: str, start: str, end: str) -> bool:
        value = DhcpManager._ip_to_int(ip)
        return value is not None and int(ipaddress.IPv4Address(start)) <= value <= int(ipaddress.IPv4Address(end))

    @staticmethod
    def reservation_match(existing, hw_address):
        return next((item for item in existing if item["hw-address"].strip().lower().replace("-", ":") == hw_address), None)

    @staticmethod
    def reservation_kept(match, ip_address):
        return ip_address is None or ip_address == match["ip-address"]

    @staticmethod
    def address_parts(config: dict[str, Any], *, include_gateways: bool = True):
        """Yield the picker's infrastructure inputs with their origin kind."""
        dhcp = config.get("Dhcp4", {})
        subnets = [subnet for subnet in dhcp.get("subnet4", []) if isinstance(subnet, dict)]
        subnet_options = {id(option) for subnet in subnets
                          for option in (subnet.get("option-data") if isinstance(subnet.get("option-data"), list) else [])
                          if isinstance(option, dict)}
        if include_gateways:
            for subnet in subnets:
                network = ipaddress.IPv4Network(str(subnet["subnet"]), strict=False)
                yield "subnet-gateway", str(network.network_address + 1)

        def options(value):
            if isinstance(value, dict):
                name = value.get("name")
                if name in {"routers", "domain-name-servers"}:
                    kind = "subnet-router" if name == "routers" and id(value) in subnet_options else name
                    for part in str(value.get("data", "")).split(","):
                        yield kind, part.strip()
                for child in value.values():
                    yield from options(child)
            elif isinstance(value, list):
                for child in value:
                    yield from options(child)

        yield from options(dhcp)

    def taken_addresses(self, dns=None, exempt_name: str | None = None) -> set[str]:
        from agathodaimon.lib.unbound_dns.index import DnsError, DnsManager

        config = self.get_config()
        taken = {item["ip-address"] for item in self.get_reservations()}
        taken.update(item["ip-address"] for item in self.get_leases())
        taken.update(address for _kind, address in self.address_parts(config) if address)
        try:
            exempt = exempt_name.rstrip(".").lower() if exempt_name else None
            taken.update(row["target"] for row in (dns or DnsManager())._all_local_records()
                         if row["type"] == "A" and row["name"] != exempt)
        except (DnsError, OSError) as exc:
            raise DhcpError(str(exc)) from exc
        return taken

    def _get_next_available_reserved_ip(self, dns=None) -> str:
        start, end = self._get_reserved_range()
        used = self.taken_addresses(dns)
        for value in range(int(ipaddress.IPv4Address(start)), int(ipaddress.IPv4Address(end)) + 1):
            candidate = str(ipaddress.IPv4Address(value))
            if candidate not in used:
                return candidate
        raise DhcpError("dhcp-no-free-reserved-address")

    @identity_locked
    def add_reservation(self, hw_address: str, ip_address: str | None = None, hostname: str | None = None) -> dict[str, Any]:
        hw_address = normalize_mac(hw_address)
        self.changed = False
        self.mutation_performed = False
        config = self.get_config()
        existing = self.get_reservations()
        match = self.reservation_match(existing, hw_address)
        if match is not None:
            if self.reservation_kept(match, ip_address):
                return {**match, "hw-address": hw_address}
            raise DhcpError("reservation with this MAC address already exists")
        if ip_address is not None and self._validate_ip_in_pool(ip_address):
            raise DhcpError("dhcp-ip-inside-pool")
        if ip_address is None:
            ip_address = self._get_next_available_reserved_ip()
        elif not self._validate_ip_address(ip_address) or not self._validate_ip_in_reserved_range(ip_address):
            start, end = self._get_reserved_range()
            raise DhcpError(f"IP address is outside the reserved range ({start} - {end})")
        else:
            from agathodaimon.lib.unbound_dns.index import DnsError, DnsManager
            try:
                canonical = DnsManager.canonical_name(hostname) if hostname else None
            except DnsError as exc:
                raise DhcpError(str(exc)) from exc
            if ip_address in self.taken_addresses(exempt_name=canonical):
                raise DhcpError("dhcp-ip-taken")
        subnets = self._subnets(config)
        if not subnets:
            raise DhcpError("no subnet4 configuration found")
        reservation: dict[str, Any] = {"hw-address": hw_address.lower().replace("-", ":"), "ip-address": ip_address}
        if hostname:
            reservation["hostname"] = hostname
        subnets[0].setdefault("reservations", []).append(reservation)
        self.update_config(config)
        if self.changed:
            return {**reservation, "created": hw_address}
        return reservation

    @identity_locked
    def remove_reservation(self, identifier: str) -> bool:
        self.changed = False
        self.mutation_performed = False
        config = self.get_config()
        held = held_macs()
        for subnet in self._subnets(config):
            for item in subnet.get("reservations", []):
                mac = str(item.get("hw-address", "")).lower()
                if (mac == identifier.lower() or item.get("ip-address") == identifier) and mac.replace("-", ":") in held:
                    raise DhcpError("dhcp-reservation-held-by-firewall")
        removed = False
        for subnet in self._subnets(config):
            before = subnet.get("reservations", [])
            after = [item for item in before if str(item.get("hw-address", "")).lower() != identifier.lower() and item.get("ip-address") != identifier]
            removed |= len(after) != len(before)
            subnet["reservations"] = after
        if removed:
            self.update_config(config)
        return removed

    @identity_locked
    def update_reservation_ip(self, identifier: str, new_ip: str) -> dict[str, Any]:
        if not self._validate_ip_in_reserved_range(new_ip):
            start, end = self._get_reserved_range()
            raise DhcpError(f"IP address is outside the reserved range ({start} - {end})")
        config = self.get_config()
        matches: dict[str, Any] | None = None
        for subnet in self._subnets(config):
            for item in subnet.get("reservations", []):
                is_target = str(item.get("hw-address", "")).lower() == identifier.lower() or item.get("ip-address") == identifier
                if not is_target and item.get("ip-address") == new_ip:
                    raise DhcpError("IP address is already assigned")
                if is_target:
                    matches = item
        if matches is None:
            raise DhcpError("reservation not found")
        mac = str(matches.get("hw-address", "")).lower().replace("-", ":")
        if matches.get("ip-address") != new_ip and mac in held_macs():
            raise DhcpError("dhcp-reservation-held-by-firewall")
        matches["ip-address"] = new_ip
        self.update_config(config)
        return {"hw-address": matches.get("hw-address", ""), "ip-address": new_ip, "hostname": matches.get("hostname", "")}

    @identity_locked
    def update_reservation_hostname(self, identifier: str, hostname: str) -> dict[str, Any]:
        from agathodaimon.lib.unbound_dns.index import DnsError, DnsManager

        self.changed = False
        self.mutation_performed = False
        try:
            DnsManager.canonical_name(hostname)
        except DnsError as exc:
            raise DhcpError(str(exc)) from exc

        if not identifier:
            raise DhcpError("reservation not found")
        config = self.get_config()
        mac = identifier.lower()
        matches = [
            item for subnet in self._subnets(config) for item in subnet.get("reservations", [])
            if isinstance(item, dict)
            and (str(item.get("hw-address") or "").lower() == mac or item.get("ip-address") == identifier)
        ]
        if not matches:
            raise DhcpError("reservation not found")
        if len(matches) != 1:
            raise DhcpError("reservation identifier is ambiguous")
        reservation = matches[0]
        if reservation.get("hostname") != hostname:
            reservation["hostname"] = hostname
            self.update_config(config)
        return reservation

    def get_leases(self) -> list[dict[str, Any]]:
        trace_active = _load_trace.context_active()
        try:
            with _load_trace.span(
                "agathodaimon.network.dhcp.leases.prepare",
                road="staff-dispatch-preparation",
                source_state="appliance-caduceus-bind",
            ):
                appliance = json.loads(self.appliance_config_path.read_text(encoding="utf-8"))
                bind = appliance["caduceus"]["bind"]
                if not isinstance(bind, str) or not bind.strip():
                    raise ValueError("caduceus.bind must be a non-empty string")
                bind = bind.strip()
                if "://" not in bind:
                    bind = "http://" + bind
                from urllib.parse import urlsplit
                parsed = urlsplit(bind)
                if parsed.scheme not in {"http", "https"} or not parsed.hostname or not parsed.port:
                    raise ValueError("caduceus.bind must identify an HTTP host and port")
                host = parsed.hostname
                if host in {"0.0.0.0", "::", "[::]"}:
                    host = "127.0.0.1"
                elif host != "localhost":
                    try:
                        address = ipaddress.ip_address(host)
                    except ValueError as exc:
                        raise ValueError("caduceus.bind must identify a local listener") from exc
                    if not address.is_loopback:
                        raise ValueError("caduceus.bind must identify a local listener")
                url = f"{parsed.scheme}://127.0.0.1:{parsed.port}{self.LEASES_PATH}"
                request = UrlRequest(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
            if trace_active:
                try:
                    for name, value in _load_trace.loopback_headers().items():
                        request.add_header(name, value)
                except (TypeError, ValueError, UnicodeError):
                    request = UrlRequest(url, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
            with _load_trace.span(
                "agathodaimon.network.dhcp.leases.loopback",
                road="loopback-caduceus",
                source_state="native-kea-lease-files",
            ):
                with urlopen(request, timeout=10) as response:
                    envelope = json.loads(response.read().decode("utf-8"))
                _load_trace.merge_reply_context(envelope)
        except (HTTPError, URLError, TimeoutError) as exc:
            raise DhcpError(f"caduceus-leases-unavailable:{exc}") from exc
        except (OSError, KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DhcpError(f"caduceus-leases-unavailable:{exc}") from exc
        with _load_trace.span(
            "agathodaimon.network.dhcp.leases.projection",
            road="staff",
            source_state="caduceus-native-lease-reply",
        ):
            if not isinstance(envelope, dict):
                raise DhcpError("caduceus-leases-malformed:envelope-must-be-object")
            payload = envelope.get("payload", envelope)
            if not isinstance(payload, dict):
                raise DhcpError("caduceus-leases-malformed:payload-must-be-object")
            if envelope.get("ok") is False or payload.get("ok") is False:
                signal = nullable_signal(payload.get("first_missing_signal", nullable_signal(envelope.get("first_missing_signal"))))
                raise DhcpError(f"caduceus-leases-unavailable:{signal or 'door-reported-failure'}")
            if envelope.get("ok") is not True and payload.get("ok") is not True:
                raise DhcpError("caduceus-leases-malformed:ok-signal-missing")
            rows = payload.get("result")
            if not isinstance(rows, list):
                raise DhcpError("caduceus-leases-malformed:result-must-be-list")
            leases: list[dict[str, Any]] = []
            for row in rows:
                if not isinstance(row, dict):
                    raise DhcpError("caduceus-leases-malformed:row-must-be-object")
                mac = row.get("mac")
                address = row.get("ip")
                if not isinstance(mac, str) or not mac.strip():
                    raise DhcpError("caduceus-leases-malformed:missing-mac")
                if not isinstance(address, str) or not address.strip():
                    raise DhcpError("caduceus-leases-malformed:missing-ip")
                leases.append({
                    "hw-address": mac.lower(),
                    "ip-address": address,
                    "hostname": str(row.get("hostname", "")),
                    "last_activity": str(row.get("last_activity", "")),
                    "provenance": str(row.get("provenance", "")),
                })
            return leases

    def leases(self) -> list[dict[str, str]]:
        """Project native Caduceus lease rows as observed state."""
        values: list[dict[str, str]] = []
        for lease in self.get_leases():
            try:
                mac = normalize_mac(lease["hw-address"])
            except DhcpError:
                continue
            values.append({"mac": mac, "ip": lease["ip-address"], "hostname": lease["hostname"], "last_activity": lease["last_activity"], "provenance": lease["provenance"]})
        return sorted(values, key=lambda item: item["mac"])

    def boundary(self) -> list[dict[str, str]]:
        """Discover reservation space from every loaded subnet and pool boundary."""
        values: list[dict[str, str]] = []
        for subnet in self._subnets():
            try:
                network = ipaddress.ip_network(str(subnet.get("subnet", "")), strict=False)
            except ValueError:
                continue
            ranges: list[tuple[int, int]] = []
            pools = subnet.get("pools", [])
            for pool in pools if isinstance(pools, list) else []:
                text = str(pool.get("pool", "")) if isinstance(pool, dict) else ""
                if " - " not in text:
                    continue
                try:
                    start, end = (ipaddress.ip_address(part.strip()) for part in text.split(" - ", 1))
                except ValueError:
                    continue
                ranges.append((int(start), int(end)))
            if ranges:
                low, high = int(network.network_address) + 2, min(start for start, _ in ranges) - 1
                if low <= high:
                    values.append({"subnet": str(network), "start": str(ipaddress.ip_address(low)), "end": str(ipaddress.ip_address(high)), "discovery": "loaded-kea-pool-boundary"})
        return values

    def get_current_boundary(self) -> int:
        start, _ = self._get_pool_range()
        if start is None:
            subnets = self._subnets()
            return 253 if subnets and not subnets[0].get("pools") else 48
        subnets = self._subnets()
        network = ipaddress.IPv4Network(str(subnets[0].get("subnet", "192.168.123.0/24")), strict=False)
        return max(0, min(253, int(ipaddress.IPv4Address(start)) - int(network.network_address) - 2))

    def health(self) -> dict[str, Any]:
        self.get_config()
        service = unit.is_active(self.SERVICE, runner=lambda command: self._command(command, required=False))
        if service.returncode != 0:
            raise DhcpError("Kea DHCP service is not active")
        return {"config_readable": True, "service_answering": True, "service": self.SERVICE}

    def get_statistics(self) -> dict[str, Any]:
        subnets = self._subnets()
        homeserver_ip = "192.168.123.1"
        if subnets:
            for option in subnets[0].get("option-data", []):
                if option.get("name") == "routers":
                    homeserver_ip = option.get("data", homeserver_ip)
        reservations, leases = self.get_reservations(), self.get_leases()
        reserved_macs = {item["hw-address"].lower() for item in reservations}
        active = [item for item in leases if item["hw-address"].lower() not in reserved_macs]
        start, end = self._get_pool_range()
        total = int(ipaddress.IPv4Address(end)) - int(ipaddress.IPv4Address(start)) + 1 if start and end else 0
        host_macs = {item["hw-address"].lower() for item in reservations + leases}
        return {"homeserver_ip": homeserver_ip, "reservations_count": len(reservations), "reservations_total": self.get_current_boundary(), "leases_count": len(active), "leases_total": total, "host_count": len(host_macs), "lease_ratio": len(active) / total if total else 0.0, "pool_boundary": self.boundary()}

    @identity_locked
    def update_pool_boundary(self, max_reservations: int) -> bool:
        if not 0 <= max_reservations <= 253:
            raise DhcpError("max reservations must be between 0 and 253")
        config = self.get_config()
        reservations, leases = self.get_reservations(), self.get_leases()
        if max_reservations < len(reservations):
            raise DhcpError(f"cannot set max reservations below current count ({len(reservations)})")
        subnets = self._subnets(config)
        if not subnets:
            raise DhcpError("no subnet4 configuration found")
        network = ipaddress.IPv4Network(str(subnets[0].get("subnet", "192.168.123.0/24")), strict=False)
        end_reserved = int(network.network_address) + max_reservations + 1
        reserved_pairs = {(normalize_mac(r["hw-address"]), r["ip-address"]) for r in reservations}
        for lease in leases:
            try:
                lease_ip = ipaddress.IPv4Address(lease["ip-address"])
            except ValueError:
                continue
            if lease_ip not in network or (max_reservations != 253 and int(lease_ip) > end_reserved):
                continue
            try:
                lease_mac = normalize_mac(lease["hw-address"])
            except DhcpError:
                lease_mac = None
            if (lease_mac, lease["ip-address"]) not in reserved_pairs:
                raise DhcpError(f"active lease {lease['ip-address']} falls outside new dynamic pool")
        if max_reservations > 253 - len([x for x in leases if x["hw-address"].lower() not in {r["hw-address"].lower() for r in reservations}]):
            raise DhcpError("new boundary cannot accommodate active leases")
        for item in reservations:
            if int(ipaddress.IPv4Address(item["ip-address"])) > end_reserved:
                raise DhcpError(f"existing reservation {item['ip-address']} is outside new reserved range")
        if max_reservations == 253:
            subnets[0]["pools"] = []
        else:
            start = network.network_address + max_reservations + 2
            end = network.broadcast_address - 1
            subnets[0]["pools"] = [{"pool": f"{start} - {end}"}]
        self.update_config(config)
        return True


