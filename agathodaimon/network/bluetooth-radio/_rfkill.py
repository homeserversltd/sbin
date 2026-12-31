"""Bluetooth radio posture and direct sysfs switching."""
from agathodaimon._nidus.path import runtime_root
from agathodaimon._nidus.receipt_fields import nullable_signal


class RadioError(ValueError):
    pass


def radios():
    directory = runtime_root() / "sys/class/rfkill"
    found = []
    for node in sorted(directory.glob("rfkill*"), key=lambda path: path.name):
        if (node / "type").read_text(encoding="ascii").strip() != "bluetooth":
            continue
        try:
            name = (node / "name").read_text(encoding="utf-8").strip() or node.name
        except (OSError, UnicodeError):
            name = node.name
        soft = (node / "soft").read_text(encoding="ascii").strip() == "1"
        hard = (node / "hard").read_text(encoding="ascii").strip() == "1"
        found.append({"device": name, "rfkill": node.name,
                      "enabled": not soft and not hard,
                      "soft_blocked": soft, "hard_blocked": hard})
    return found


def posture(items):
    return {"present": bool(items), "enabled": any(item["enabled"] for item in items),
            "device": items[0]["device"] if items else None, "radios": items}


def read():
    try:
        return {"ok": True, "action": "bluetooth-radio-get", "completed": True,
                "first_missing_signal": None, **posture(radios())}
    except (OSError, UnicodeError, ValueError):
        return {"ok": False, "action": "bluetooth-radio-get", "completed": False,
                "first_missing_signal": "bluetooth-radio-read-failed"}


def set_radio(payload, enabled):
    try:
        items = radios()
        device = payload.get("device")
        if "device" in payload and (not isinstance(device, str) or not device):
            raise RadioError("bluetooth-device-invalid")
        targets = [item for item in items if device is None or device in (item["device"], item["rfkill"])]
        if not targets:
            raise RadioError("bluetooth-radio-absent")
        if enabled and any(item["hard_blocked"] for item in targets):
            raise RadioError("bluetooth-hard-blocked")
        desired = "0" if enabled else "1"
        for item in targets:
            soft = runtime_root() / "sys/class/rfkill" / item["rfkill"] / "soft"
            soft.write_text(desired, encoding="ascii")
            if soft.read_text(encoding="ascii").strip() != desired:
                raise RadioError("bluetooth-radio-did-not-converge")
        return {"ok": True, "action": "bluetooth-radio", "completed": True,
                "first_missing_signal": None, **posture(radios())}
    except RadioError as error:
        signal = str(error)
    except (OSError, UnicodeError, ValueError):
        signal = "bluetooth-radio-did-not-converge"
    return {"ok": False, "action": "bluetooth-radio", "completed": False,
            "first_missing_signal": nullable_signal(signal)}
