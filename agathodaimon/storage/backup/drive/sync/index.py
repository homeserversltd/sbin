"""Pull a paired HomeServer's NAS onto the local backup drive."""
from __future__ import annotations

import http.client
from importlib import import_module
import json
import os
import re
import time

from agathodaimon import _envelope
from agathodaimon.storage.backup.drive.status import index as drive_status
from agathodaimon.storage.backup.mirror.pull import index as mirror_pull
from agathodaimon._nidus.receipt_fields import nullable_signal

verify = import_module("agathodaimon.storage.backup.drive.verify-legitimacy.index")
MAC = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")


def gateway_mac():
    connection = None
    try:
        host, port = mirror_pull.seat()
        connection = http.client.HTTPConnection(host, port, timeout=5)
        connection.request("GET", "/api/v1/ruyi?seat=1")
        response = connection.getresponse()
        body = response.read(65536)
        if response.status != 200 or len(body) == 65536:
            return None
        value = json.loads(body)
        mac = value.get("seat", {}).get("mac")
        if value.get("ok") is not True or value.get("service") != "caduceus" or not isinstance(mac, str):
            return None
        mac = mac.lower()
        return mac if MAC.fullmatch(mac) else None
    except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException, mirror_pull.nas.Refusal):
        return None
    finally:
        if connection is not None:
            connection.close()


def main(argv=None):
    del argv
    started = time.monotonic()
    result = {"ok": False, "durationMs": 0, "outcome": "refused", "reportPosted": False,
              "first_missing_signal": "backup-drive-sync-unavailable"}
    try:
        _envelope.read(known_fields=(), max_input_bytes=65536)
        if os.geteuid() != 0:
            return finish(result, started)
        result["first_missing_signal"] = "backup-drive-not-legit"
        if verify.observe().get("legit") is not True:
            return finish(result, started)
        result["first_missing_signal"] = "backup-drive-not-paired"
        status = drive_status.status()
        if not status.get("ok") or status.get("state") != "accepted":
            return finish(result, started)
        # The tablet accepts single-LAN-gateway route stability across these
        # calls; pull independently authenticates the pairing credential.
        mac = gateway_mac()
        if mac is None:
            return finish(result, started)
        result["first_missing_signal"] = "backup-drive-sync-failed"
        pulled = mirror_pull.pull({"home": {"mac": mac}})
        if pulled.get("ok") is True:
            result.update(ok=True, outcome=pulled.get("outcome") or "ok", first_missing_signal=None)
        else:
            signal = nullable_signal(pulled.get("first_missing_signal"))
            if signal == "single-instance-lock-contended":
                signal = "backup-drive-sync-busy"
            elif signal in ("backup-pair-credential-unavailable", "mirror-home-unenrolled"):
                signal = "backup-drive-not-paired"
            else:
                signal = "backup-drive-sync-failed"
            result.update(outcome=pulled.get("outcome") or "failed", first_missing_signal=nullable_signal(signal))
    except Exception:
        pass
    return finish(result, started)


def finish(result, started):
    result["durationMs"] = max(0, int((time.monotonic() - started) * 1000))
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
