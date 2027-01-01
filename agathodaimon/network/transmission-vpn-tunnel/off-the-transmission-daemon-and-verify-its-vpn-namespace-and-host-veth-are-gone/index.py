"""Stop the native Transmission unit and verify the VPN namespace and host veth are gone."""
from __future__ import annotations

import json
import subprocess
import time
from typing import Any

from agathodaimon._nidus.run import run as nidus_run
from agathodaimon._nidus.unit import systemctl
from agathodaimon.transmission import runtime as rt
from agathodaimon._nidus.receipt_fields import nullable_signal


_READBACK_TIMEOUT = 180
_TERMINAL_NONACTIVE_STATES = {"inactive", "failed", "unknown", "maintenance"}


def _tunnel_present(interface: str) -> tuple[bool, bool]:
    names = rt.namespace_names()
    present = rt.VPN_NAMESPACE in names
    if not present:
        return False, False
    if not isinstance(interface, str) or not rt._IFACE_RE.fullmatch(interface):
        raise rt.TransmissionError("transmission-provider-interface-invalid", "final-readback")
    return True, bool(rt._link_data(rt.VPN_NAMESPACE, interface))


def _host_veth_present() -> bool:
    # An unsuccessful single-device lookup would not prove absence.
    try:
        reply = nidus_run(rt.command_argv((rt.IP, "-j", "link", "show")), timeout=5)
        links = json.loads(reply.stdout) if reply.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, UnicodeError, json.JSONDecodeError, rt.TransmissionError):
        links = None
    if not isinstance(links, list) or any(
            not isinstance(link, dict) or not isinstance(link.get("ifname"), str) for link in links):
        raise rt.TransmissionError("transmission-down-host-veth-readback-failed", "final-readback")
    return any(link["ifname"] == rt.HOST_VETH for link in links)


def dispatch(request: Any) -> dict[str, Any]:
    result = rt.receipt()
    result["rpcPort"] = None
    rung = "provider"
    try:
        options, _providers = rt.resolve_bound_vpn(request)
        provider = options["provider"]
        if not isinstance(provider, str):
            raise rt.TransmissionError("transmission-vpn-provider-unknown", "provider-resolution")
        result["provider"] = provider
        rt._stamp(result, "provider", {"selected": provider}, False, "resolve", {"provider": provider})

        rung = "daemon"
        native_before = rt.unit_state(rt.NATIVE_UNIT, step="native-preflight")
        hold_unit = rt.HOLD_UNIT.format(provider)
        hold_before = rt.unit_state(hold_unit, step="hold-preflight")
        result["nativeUnit"] = rt.NATIVE_UNIT
        result["holdUnit"] = hold_unit
        result["nativeStateBefore"] = native_before
        result["holdStateBefore"] = hold_before
        forward_state = rt.read_provider_state(provider)
        tunnel_interface = (forward_state.get("tunnelInterface")
                            if forward_state is not None else None)
        if tunnel_interface is None:
            protocol_face = rt.provider_face(provider, options["protocol"]).select_protocol(
                options["protocol"])
            tunnel_interface = protocol_face.interface_name()
        if not isinstance(tunnel_interface, str) or not rt._IFACE_RE.fullmatch(tunnel_interface):
            raise rt.TransmissionError("transmission-provider-interface-invalid", "tunnel-preflight")
        result["tunnelInterfaceBeforeStop"] = tunnel_interface
        stopped = systemctl("stop", rt.NATIVE_UNIT,
                            runner=lambda argv: rt.run(["/usr/bin/systemctl", *argv[1:]],
                                                       timeout=180, step="native-stop"))
        if stopped.returncode != 0:
            raise rt.TransmissionError("transmission-native-stop-failed", "daemon",
                                       {"nativeUnit": rt.NATIVE_UNIT,
                                        "nativeStateBefore": native_before,
                                        "holdUnit": hold_unit,
                                        "holdStateBefore": hold_before})
        rt._stamp(result, "daemon", {"unit": rt.NATIVE_UNIT, "state": native_before},
                  [rt.NATIVE_UNIT, hold_unit], "stop-native-unit-for-hold-cleanup",
                  {"stopRequested": True, "returnCode": stopped.returncode})

        rung = "hold"
        deadline = time.monotonic() + _READBACK_TIMEOUT
        final: dict[str, Any] = {}
        while True:
            native_state = rt.unit_state(rt.NATIVE_UNIT, step="native-stop-readback")
            hold_state = rt.unit_state(hold_unit, step="hold-stop-readback")
            namespace_present, tunnel_present = _tunnel_present(tunnel_interface)
            final = {"nativeState": native_state, "holdUnit": hold_unit,
                     "holdState": hold_state, "namespacePreserved": namespace_present,
                     "tunnelInterfacePresent": tunnel_present}
            if (native_state in _TERMINAL_NONACTIVE_STATES
                    and hold_state in _TERMINAL_NONACTIVE_STATES):
                if namespace_present:
                    raise rt.TransmissionError("transmission-down-namespace-preserved", "final-readback", final)
                final["hostVethPresent"] = _host_veth_present()
                if final["hostVethPresent"]:
                    raise rt.TransmissionError("transmission-down-host-veth-preserved", "final-readback", final)
                break
            if time.monotonic() >= deadline:
                raise rt.TransmissionError("transmission-down-readback-timeout", "final-readback", final)
            time.sleep(1)
        result["nativeState"] = native_state
        result["holdState"] = hold_state
        result["namespacePreserved"] = namespace_present
        result["hostVethPresent"] = final["hostVethPresent"]
        rt._stamp(result, "hold", {"unit": hold_unit, "stateBefore": hold_before},
                  [hold_unit] if hold_before not in _TERMINAL_NONACTIVE_STATES else [],
                  "read-hold-state-without-direct-stop", {"state": hold_state})

        rung = "final-readback"
        rt._stamp(result, "final-readback", {"namespacePresent": namespace_present,
                                            "hostVethPresent": final["hostVethPresent"]}, False,
                  "read-terminal-units-namespace-and-host-veth-absent", final)
        result["ok"] = True
        result["first_missing_signal"] = None
        return rt.finish(result, request)
    except Exception as failure:
        if isinstance(failure, rt.TransmissionError):
            result["first_missing_signal"] = nullable_signal(failure.signal_name)
            result["failedRung"] = failure.step
            if failure.detail:
                result.update(failure.detail)
        else:
            result["first_missing_signal"] = "transmission-down-failed"
            result["failedRung"] = rung
        result["ok"] = False
        if not result["steps"] or result["steps"][-1].get("step") != result["failedRung"]:
            rt._stamp(result, result["failedRung"], {"completed": False}, False,
                      "failed-before-rung-completion", {"ok": False})
        return rt.finish(result, request)


_BAND = "network/transmission-vpn-tunnel/off-the-transmission-daemon-and-verify-its-vpn-namespace-and-host-veth-are-gone"


def main(argv=None) -> int:
    del argv
    request = None
    try:
        request = rt.read_request()
        result = dispatch(request)
    except Exception as failure:
        result = rt.finish(rt.failure_receipt(failure), request)
    return rt.print_receipt(result, _BAND, stamp_band=True)


if __name__ == "__main__":
    raise SystemExit(main())
