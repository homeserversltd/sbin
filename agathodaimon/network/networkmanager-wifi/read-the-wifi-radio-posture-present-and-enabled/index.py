"""Read Wi-Fi device presence and the NetworkManager radio state."""
import json
from pathlib import Path

from agathodaimon.network.wifi import _nmcli
from agathodaimon._nidus.receipt_fields import nullable_signal


def main(argv=None):
    result = _nmcli._receipt("radio-get", True)
    result.update(
                  present=False, enabled=False, device=None, radios=[],
                  ethernet_connected=False, ethernet_devices=[])
    if Path("/usr/bin/nmcli").exists():
        try:
            output = _nmcli._run_nmcli(("-t", "-f", "TYPE,DEVICE,STATE", "device"))
            fields = [_nmcli._nmcli_fields(line) for line in output.splitlines()]
            devices = [row[1] for row in fields if len(row) == 3 and row[0] == "wifi" and row[1]]
            ethernet = sorted(row[1] for row in fields if len(row) == 3
                              and row[0] == "ethernet" and row[1]
                              and not row[1].startswith("veth") and row[2] == "connected")
            result.update(ethernet_connected=bool(ethernet), ethernet_devices=ethernet)
            if devices:
                result["present"] = True
                result["device"] = devices[0]
            if result["present"]:
                state = _nmcli._run_nmcli(("radio", "wifi")).strip()
                if state not in ("enabled", "disabled"):
                    raise _nmcli.WifiRefused("wifi-radio-state-invalid")
                result["enabled"] = state == "enabled"
                result["radios"] = [
                    {"device": device, "product": _nmcli._radio_product(device),
                     "enabled": _nmcli._radio_enabled(device, result["enabled"])}
                    for device in devices
                ]
        except _nmcli.WifiRefused as error:
            result.update(ok=False, completed=False, first_missing_signal=nullable_signal(str(error)),
                          ethernet_connected=False, ethernet_devices=[])
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1
